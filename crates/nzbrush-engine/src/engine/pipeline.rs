use super::checkpoint::{disk_signature_matches, DownloadPhaseOutcome};
use super::*;
use tracing::Instrument;

/// Releases the schedule loop's in-flight expiry dispatch flag on completion, panic, or abort.
struct ExpiryDispatchGuard(Arc<AtomicBool>);

impl Drop for ExpiryDispatchGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl NzbEngine {
    /// Pick the next downloadable job respecting global pause, category pause, item pause,
    /// `Force` priority bypass, propagation delay, `top_only`, and jobs already in PP/active download.
    fn select_next_downloadable_job(&self) -> Result<Option<JobRecord>> {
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
            return Ok(None);
        }

        let cfg = self.config_snapshot();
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
                    if let Some(pdate) = job.post_date {
                        let age_secs = now.saturating_sub(pdate);
                        if age_secs < (cfg.propagation_delay_mins as i64) * 60 {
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

    pub(super) async fn run_pre_check(&self, job: &mut JobRecord) -> Result<bool> {
        let _ = self
            .store
            .reconcile_par2_recovery_flags(Some(&job.nzo_id))?;
        let files = self.store.get_job_files(&job.nzo_id)?;
        let mut checked = 0usize;
        let mut missing = 0usize;
        for f in files.iter().filter(|f| !f.deleted && !f.is_par2_recovery) {
            let segs = self.store.get_file_segments(&job.nzo_id, f.file_index)?;
            let group = f.groups.first().map(|s| s.as_str());
            if let Some(first) = segs.first() {
                checked += 1;
                let bid = format!(
                    "<{}>",
                    first.message_id.trim_matches(|c| c == '<' || c == '>')
                );
                match self.pool.stat_article(&bid, group, job.post_date).await {
                    Ok(true) => {}
                    Ok(false) => {
                        missing += 1;
                    }
                    Err(
                        err @ (NntpError::ConnectionLimit(_)
                        | NntpError::TemporaryAuthUnavailable(_)
                        | NntpError::ProviderDeferred(_)
                        | NntpError::AuthFailed(_)),
                    ) => {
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
                            "Pre-check deferred to main download due to provider error"
                        );
                        // Temporary connection/IP limit, temporary auth outage, or credential
                        // rejection is not a missing article; defer to main download handling.
                        return Ok(true);
                    }
                    Err(_) => {
                        missing += 1;
                    }
                }
            }
        }
        job.pre_check_done = true;
        self.store.update_job(job)?;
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
            Ok(false)
        } else {
            Ok(true)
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
        if cfg.pre_check && !job.pre_check_done {
            let ok = self
                .run_pre_check(&mut job)
                .instrument(dl_span.clone())
                .await?;
            if !ok {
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
        }

        // Download Phase
        job.status = JobStatus::Downloading;
        job.fail_message.clear();
        self.store.update_job(&job)?;

        let dl_outcome = self
            .download_job_files(&mut job)
            .instrument(dl_span)
            .await?;
        let dl_elapsed = dl_start.elapsed();
        let download_time = dl_elapsed.as_secs();
        let download_duration_ms =
            (dl_elapsed.as_millis() as u64).max(if dl_elapsed.is_zero() { 0 } else { 1 });

        // Sync live provider stats into SQLite
        for st in self.pool.all_stats() {
            let _ = self.store.upsert_server_stats(&st);
        }

        match dl_outcome {
            DownloadPhaseOutcome::Cancelled => {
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
                self.store.update_job(&job)?;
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
                tracing::warn!(
                    component = "pipeline",
                    nzo_id = %job.nzo_id,
                    server = %req_fail.server_name,
                    reason = %req_fail.reason,
                    elapsed_secs = download_time,
                    "Download paused: required server failed"
                );
                job.status = JobStatus::Queued;
                self.store.update_job(&job)?;
                self.provider_auth_paused.store(true, Ordering::SeqCst);
                self.pause_global(Some(format!(
                    "Required server '{}' failed: {}",
                    req_fail.server_name, req_fail.reason
                )))
                .await;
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
                self.store.update_job(&job)?;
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
                self.store.update_job(&job)?;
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
                self.store.update_job(&job)?;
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
                    },
                );
                job.status = JobStatus::Verifying;
                self.store.update_job(&job)?;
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
        ) = match handoff {
            Some(d) => (
                Some(d.streaming_par2),
                d.direct_unpack_report,
                d.download_time,
                d.download_duration_ms,
                d.bytes_tried,
            ),
            None => (
                restored,
                None,
                0,
                0,
                job.bytes_downloaded.max(job.bytes_total),
            ),
        };
        let retry_streaming_par2 = streaming_par2.clone();
        let retry_direct_unpack_report = direct_unpack_report.clone();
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
        let fetcher = EnginePar2Fetcher {
            cfg: pp_cfg.clone(),
            store: Arc::clone(&self.store),
            pool: Arc::clone(&self.pool),
            limiter: Arc::clone(&self.limiter),
            shutdown_requested: Arc::clone(&pp_cancel.stop),
            progress: Arc::clone(&pp_cancel.fetch),
            nzo_id: job.nzo_id.clone(),
            work_dir: job.work_dir.clone(),
            post_date: job.post_date,
            paused_outcome: Mutex::new(None),
            provider_warnings: Mutex::new(Vec::new()),
        };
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
        let par2_warnings = std::mem::take(&mut *fetcher.provider_warnings.lock());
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
            fetcher.paused_outcome.lock().take();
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
                ..
            }) => {
                let pp_time = pp_start.elapsed().as_secs();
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
                self.store.update_job(&job)?;
                self.clear_clean_resume_cache_for_job(&job.nzo_id);
                let _ = self.store.clear_postproc_checkpoint(&job.nzo_id);
                self.record_history_entry(&job, download_time, pp_time)?;
                self.completed_since_idle.fetch_add(1, Ordering::SeqCst);
                self.processed_since_idle.fetch_add(1, Ordering::SeqCst);
                tracing::info!(
                    component = "pipeline",
                    nzo_id = %job.nzo_id,
                    outcome = "Completed",
                    name = %job.name,
                    category = %job.category,
                    storage = %final_dir.display(),
                    download_secs = download_time,
                    postproc_secs = pp_time,
                    "Post-processing completed"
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
                ..
            }) => {
                let pp_time = pp_start.elapsed().as_secs();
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
                self.store.update_job(&job)?;
                self.clear_clean_resume_cache_for_job(&job.nzo_id);
                let _ = self.store.clear_postproc_checkpoint(&job.nzo_id);
                self.record_history_entry(&job, download_time, pp_time)?;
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
                self.store.update_job(&job)?;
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
                let pause = fetcher.paused_outcome.lock().take();
                if let Some(pause) = pause {
                    if let Some(sv) = retry_streaming_par2 {
                        self.pending_postproc.lock().insert(
                            job.nzo_id.clone(),
                            PendingPostProcData {
                                streaming_par2: sv,
                                direct_unpack_report: retry_direct_unpack_report,
                                download_time,
                                download_duration_ms,
                                bytes_tried,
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
                            self.store.update_job(&job)?;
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
                self.store.update_job(&job)?;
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
                self.store.update_job(&job)?;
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
                    Err(_) => {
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
                    Err(_) => {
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

/// (`<base>.vol<start>+<count>.par2` or `<base>.vol<start>-<end>.par2`, case-insensitive).
pub(super) fn parse_par2_volume_slice_count(filename: &str) -> Option<usize> {
    nzbrush_core::nzb::par2_volume_slice_count(filename)
}

/// Choose the minimal batch of undownloaded recovery volumes covering `target_slices`.
///
/// When volumes carry standard `.vol<start>+<count>.par2` names, selects the smallest-overshoot
/// subset so all required volumes can be streamed concurrently in one high-priority pass.
/// Falls back to one smallest unknown volume per pass when filenames do not declare counts.
pub(super) fn select_recovery_volume_batch(
    remaining_vols: &mut Vec<JobFileRecord>,
    target_slices: usize,
) -> Vec<JobFileRecord> {
    if remaining_vols.is_empty() {
        return Vec::new();
    }
    let want = target_slices.max(1);
    let mut known: Vec<(usize, usize, u64)> = Vec::new();
    for (idx, vol) in remaining_vols.iter().enumerate() {
        if let Some(count) = parse_par2_volume_slice_count(&vol.filename) {
            known.push((idx, count, vol.declared_bytes));
        }
    }

    let mut chosen_indices: Vec<usize> = Vec::new();
    if !known.is_empty() {
        known.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.2.cmp(&b.2)));
        let mut suffix_sum = vec![0usize; known.len()];
        let mut acc = 0usize;
        for i in (0..known.len()).rev() {
            suffix_sum[i] = acc;
            acc = acc.saturating_add(known[i].1);
        }

        let mut rem = want;
        for (i, &(idx, count, _)) in known.iter().enumerate() {
            if rem == 0 {
                break;
            }
            if count <= rem || suffix_sum[i] < rem {
                chosen_indices.push(idx);
                rem = rem.saturating_sub(count);
            }
        }
        if chosen_indices.is_empty() {
            chosen_indices.push(known.last().unwrap().0);
        }
    } else if let Some((min_idx, _)) = remaining_vols
        .iter()
        .enumerate()
        .min_by_key(|(_, v)| v.declared_bytes)
    {
        chosen_indices.push(min_idx);
    }

    chosen_indices.sort_unstable();
    let chosen_set: HashSet<usize> = chosen_indices.into_iter().collect();
    let mut selected = Vec::with_capacity(chosen_set.len());
    let mut kept = Vec::with_capacity(remaining_vols.len().saturating_sub(chosen_set.len()));
    for (idx, vol) in remaining_vols.drain(..).enumerate() {
        if chosen_set.contains(&idx) {
            selected.push(vol);
        } else {
            kept.push(vol);
        }
    }
    *remaining_vols = kept;
    selected.sort_by_key(|v| v.declared_bytes);
    selected
}

enum Par2FetchPause {
    TemporaryLimit(TemporaryProviderUnavailable),
    AuthFailure(ProviderAuthFailure),
    RequiredServer(RequiredServerFailure),
}

/// On-demand PAR2 recovery volume fetcher invoked during post-processing repair.
struct EnginePar2Fetcher {
    cfg: Config,
    store: Arc<StateStore>,
    pool: Arc<ProviderPool>,
    limiter: Arc<ResourceLimiter>,
    shutdown_requested: Arc<AtomicBool>,
    progress: Arc<Par2FetchProgress>,
    nzo_id: String,
    work_dir: PathBuf,
    post_date: Option<i64>,
    paused_outcome: Mutex<Option<Par2FetchPause>>,
    provider_warnings: Mutex<Vec<String>>,
}

impl EnginePar2Fetcher {
    fn push_provider_warnings(&self, warnings: &[String]) {
        if warnings.is_empty() {
            return;
        }
        let mut out = self.provider_warnings.lock();
        for w in warnings {
            if !out.contains(w) {
                out.push(w.clone());
            }
        }
    }
}

/// Extract normalized base stem of a PAR2 filename (stripping `.par2` and optional
/// `.vol<start>+<count>` / `.vol<start>-<end>`).
fn par2_base_stem(filename: &str) -> Option<String> {
    nzbrush_core::nzb::par2_base_stem(filename)
}

/// Inspect the first 48 bytes of `.par2` files in `work_dir` to count distinct PAR2 set IDs.
fn count_par2_sets_in_dir(work_dir: &Path) -> usize {
    use std::io::Read;
    let mut set_ids: HashSet<[u8; 16]> = HashSet::new();
    let Ok(rd) = std::fs::read_dir(work_dir) else {
        return 0;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let is_par2 = p
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("par2"));
        if !is_par2 {
            continue;
        }
        if let Ok(mut f) = std::fs::File::open(&p) {
            let mut hdr = [0u8; 48];
            if f.read_exact(&mut hdr).is_ok() && &hdr[0..8] == b"PAR2\0PKT" {
                let mut sid = [0u8; 16];
                sid.copy_from_slice(&hdr[32..48]);
                set_ids.insert(sid);
            }
        }
    }
    set_ids.len()
}

/// Inspect already-downloaded `.par2` files in `work_dir` to find all base stems belonging to
/// any set ID in `target_set_ids` (enabling targeted multi-set recovery & missing-index fetches).
struct DiscoveredPar2Coverage {
    stems: HashSet<String>,
    obfuscated_par2_names: HashSet<String>,
    protected_filenames_lower: HashSet<String>,
}

fn inspect_discovered_par2_coverage(
    work_dir: &Path,
    target_set_ids: &HashSet<[u8; 16]>,
    collect_protected_names: bool,
) -> DiscoveredPar2Coverage {
    use std::io::Read;
    let mut out = DiscoveredPar2Coverage {
        stems: HashSet::new(),
        obfuscated_par2_names: HashSet::new(),
        protected_filenames_lower: HashSet::new(),
    };
    if target_set_ids.is_empty() {
        return out;
    }
    let Ok(rd) = std::fs::read_dir(work_dir) else {
        return out;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let stem = par2_base_stem(fname);
        if let Ok(mut f) = std::fs::File::open(&p) {
            let mut hdr = [0u8; 48];
            if f.read_exact(&mut hdr).is_ok() {
                let mut matched_via_header = false;
                if &hdr[0..8] == b"PAR2\0PKT" {
                    let sid: [u8; 16] = hdr[32..48].try_into().unwrap();
                    if target_set_ids.contains(&sid) {
                        matched_via_header = true;
                        if let Some(ref s) = stem {
                            out.stems.insert(s.clone());
                        } else {
                            out.obfuscated_par2_names.insert(fname.to_ascii_lowercase());
                        }
                    }
                } else if hdr[0..8] == [0u8; 8] && stem.is_some() {
                    if let Ok(sets) = load_par2_metadata_files(std::slice::from_ref(&p)) {
                        for (sid, set) in sets {
                            if target_set_ids.contains(&sid) {
                                if let Some(ref s) = stem {
                                    out.stems.insert(s.clone());
                                }
                                if collect_protected_names {
                                    for desc in set.files.values() {
                                        out.protected_filenames_lower
                                            .insert(desc.filename.to_ascii_lowercase());
                                    }
                                }
                            }
                        }
                    }
                }
                if matched_via_header && collect_protected_names {
                    if let Ok(sets) = load_par2_metadata_files(std::slice::from_ref(&p)) {
                        for (sid, set) in sets {
                            if target_set_ids.contains(&sid) {
                                for desc in set.files.values() {
                                    out.protected_filenames_lower
                                        .insert(desc.filename.to_ascii_lowercase());
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    out
}

fn find_par2_stems_for_sets(
    work_dir: &Path,
    target_set_ids: &HashSet<[u8; 16]>,
) -> HashSet<String> {
    inspect_discovered_par2_coverage(work_dir, target_set_ids, false).stems
}

/// Inspect already-downloaded `.par2` files in `work_dir` to find the base stem(s) belonging to
/// `target_set_id` (enabling targeted multi-set recovery fetches).
fn find_par2_stems_for_set(work_dir: &Path, target_set_id: [u8; 16]) -> HashSet<String> {
    find_par2_stems_for_sets(work_dir, &HashSet::from([target_set_id]))
}

/// Return any existing `.par2` files in `work_dir` whose normalized `par2_base_stem` matches `stem`.
fn find_existing_par2_files_for_stem(work_dir: &Path, stem: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(work_dir) else {
        return out;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let key = par2_base_stem(fname).unwrap_or_else(|| fname.trim().to_ascii_lowercase());
        if key == stem {
            out.push(p);
        }
    }
    out.sort();
    out
}

/// Expose on-demand PAR2 recovery transfers to the Queue for as long as articles are in flight.
/// The job leaves History meanwhile, so both edges move the History update marker.
struct FetchActiveGuard<'a>(&'a Par2FetchProgress, &'a StateStore);
impl Drop for FetchActiveGuard<'_> {
    fn drop(&mut self) {
        if self.0.active.swap(false, Ordering::AcqRel) {
            let _ = self.1.bump_history_update();
        }
    }
}

struct Par2VolLogMeta {
    filename: String,
    status: &'static str,
    segments_ok: usize,
    segments_missing: usize,
    segments_err: usize,
    segments_total: usize,
    bytes_written: u64,
    expected_bytes: u64,
    per_server: String,
}

struct Par2FetchBatchResult {
    vol_log_metas: Vec<Par2VolLogMeta>,
    disk_targets: Vec<(usize, PathBuf, bool)>,
}

#[derive(Default)]
struct Par2FetchAccum {
    complete_volumes: usize,
    partial_volumes: usize,
    failed_volumes: usize,
    total_fetched_bytes: u64,
    fetched_slices: usize,
    overall_per_server: BTreeMap<String, Par2ServerSegCounts>,
}

struct Par2FetchBatchCtx<'a> {
    cfg: &'a Config,
    set_id_short: &'a str,
    batch_round: usize,
    want_slices: usize,
    candidate_vols_now: usize,
    candidate_slices_now: usize,
    fetch_start: Instant,
}

#[derive(Default, Clone)]
struct Par2ServerSegCounts {
    ok: usize,
    missing: usize,
    err: usize,
    wire_bytes: u64,
}

fn format_par2_server_counts(counts: &BTreeMap<String, Par2ServerSegCounts>) -> String {
    if counts.is_empty() {
        return "[]".to_string();
    }
    let parts: Vec<String> = counts
        .iter()
        .map(|(srv, c)| format!("{srv}:ok={}/missing={}/err={}", c.ok, c.missing, c.err))
        .collect();
    format!("[{}]", parts.join(", "))
}

fn format_selected_par2_vols(vols: &[JobFileRecord]) -> String {
    const LIMIT: usize = 15;
    let mut parts: Vec<String> = vols
        .iter()
        .take(LIMIT)
        .map(|v| match parse_par2_volume_slice_count(&v.filename) {
            Some(c) => format!("{}(slices={c})", v.filename),
            None => format!("{}(slices=?)", v.filename),
        })
        .collect();
    if vols.len() > LIMIT {
        parts.push(format!("(+{} more)", vols.len() - LIMIT));
    }
    format!("[{}]", parts.join(", "))
}

fn describe_par2_pause(pause: &Par2FetchPause) -> String {
    match pause {
        Par2FetchPause::TemporaryLimit(tu) => format!(
            "temporary_limit(server={}, backoff_secs={}, scope={:?}): {}",
            tu.server_name, tu.retry_after_secs, tu.scope, tu.reason
        ),
        Par2FetchPause::AuthFailure(af) => {
            format!("auth_failure(server={}): {}", af.server_name, af.reason)
        }
        Par2FetchPause::RequiredServer(rf) => {
            format!("required_server(server={}): {}", rf.server_name, rf.reason)
        }
    }
}

impl EnginePar2Fetcher {
    fn init_fetch_progress(&self, files: &[JobFileRecord]) -> Result<()> {
        let progress = &*self.progress;
        let mut missing_bytes = 0u64;
        for f in files.iter().filter(|f| !f.deleted && !f.is_par2_recovery) {
            for seg in self.store.get_file_segments(&self.nzo_id, f.file_index)? {
                if matches!(seg.state, SegmentState::Missing | SegmentState::Failed) {
                    missing_bytes = missing_bytes.saturating_add(seg.declared_bytes);
                }
            }
        }
        let failed_recovery = progress.failed_recovery_bytes.load(Ordering::Relaxed);
        progress.missing_bytes.store(
            missing_bytes.saturating_add(failed_recovery),
            Ordering::Relaxed,
        );
        progress.selected_bytes.store(0, Ordering::Relaxed);
        progress.done_bytes.store(0, Ordering::Relaxed);
        Ok(())
    }

    async fn fetch_volume_batch(
        &self,
        batch_vols: Vec<JobFileRecord>,
        ctx: &Par2FetchBatchCtx<'_>,
        acc: &mut Par2FetchAccum,
    ) -> Result<Par2FetchBatchResult> {
        struct RecoverySegMeta {
            vol_idx: usize,
            seg_number: u32,
            declared_bytes: u64,
        }

        let cfg = ctx.cfg;
        let progress = &*self.progress;
        let mut assemblers: Vec<FileAssembler> = Vec::with_capacity(batch_vols.len());
        let mut verified_batches: Vec<Vec<(u32, u64, u64, u32)>> =
            Vec::with_capacity(batch_vols.len());
        let mut vol_bytes: Vec<u64> = vec![0u64; batch_vols.len()];
        let mut vol_expected_segs: Vec<usize> = vec![0usize; batch_vols.len()];
        let mut vol_prior_verified: Vec<usize> = vec![0usize; batch_vols.len()];
        let mut vol_paths: Vec<PathBuf> = Vec::with_capacity(batch_vols.len());
        let mut vol_segs_ok: Vec<usize> = vec![0usize; batch_vols.len()];
        let mut vol_segs_missing: Vec<usize> = vec![0usize; batch_vols.len()];
        let mut vol_segs_err: Vec<usize> = vec![0usize; batch_vols.len()];
        let mut vol_per_server: Vec<BTreeMap<String, Par2ServerSegCounts>> =
            vec![BTreeMap::new(); batch_vols.len()];
        let mut work_items: Vec<DynamicWorkItem> = Vec::new();
        let mut work_meta: Vec<RecoverySegMeta> = Vec::new();
        let mut default_group: Option<String> = None;

        let job_file_crc_flags = self
            .store
            .get_job_file_crc_flags(&self.nzo_id)
            .unwrap_or_default();

        for (vol_idx, vol) in batch_vols.iter().enumerate() {
            let segs = self.store.get_file_segments(&self.nzo_id, vol.file_index)?;
            let grp = vol.groups.first().cloned();
            if default_group.is_none() {
                default_group = grp.clone();
            }
            let fpath = self.work_dir.join(&vol.filename);
            let mut asm = FileAssembler::new(
                fpath.clone(),
                cfg.direct_write,
                cfg.article_cache_limit_bytes,
                self.limiter.metrics.clone(),
            );
            let persisted_verified = self
                .store
                .get_verified_segments_for_file(&self.nzo_id, vol.file_index)?;
            let (db_unverified, db_conflicted) = job_file_crc_flags
                .get(&vol.file_index)
                .copied()
                .unwrap_or((false, false));
            let mut kept_segs: HashSet<u32> = HashSet::new();
            if !persisted_verified.is_empty() {
                asm.restore_crc_flags(db_unverified, db_conflicted);
                let file_total_size = vol.actual_total_size;
                let file_declared_crc32 = vol.declared_crc32;
                let span = tracing::Span::current();
                let (reconciled_asm, rep) = tokio::task::spawn_blocking(move || {
                    let _enter = span.enter();
                    let rep = asm.reconcile_from_disk(
                        file_total_size,
                        file_declared_crc32,
                        persisted_verified,
                    );
                    rep.map(|r| (asm, r))
                })
                .await
                .map_err(|je| {
                    NzbError::Storage(format!("PAR2 disk reconcile worker panicked: {je}"))
                })??;
                asm = reconciled_asm;
                for seg_num in rep.kept_segments {
                    kept_segs.insert(seg_num);
                }
                if kept_segs.is_empty() && (db_unverified || db_conflicted) {
                    let _ = self
                        .store
                        .reset_job_file_crc_flags(&self.nzo_id, vol.file_index);
                }
                if !rep.invalidated_segments.is_empty() {
                    let reset_batch: Vec<(u32, SegmentState, u32)> = rep
                        .invalidated_segments
                        .into_iter()
                        .map(|bad_seg| (bad_seg, SegmentState::Pending, 0))
                        .collect();
                    self.store.mark_segments_state_batch(
                        &self.nzo_id,
                        vol.file_index,
                        &reset_batch,
                    )?;
                }
            } else if db_unverified || db_conflicted {
                let _ = self
                    .store
                    .reset_job_file_crc_flags(&self.nzo_id, vol.file_index);
            }
            vol_prior_verified[vol_idx] = kept_segs.len();
            assemblers.push(asm);
            verified_batches.push(Vec::with_capacity(segs.len()));
            vol_paths.push(fpath);
            vol_expected_segs[vol_idx] = segs.len();

            for seg in segs {
                if kept_segs.contains(&seg.seg_number) {
                    continue;
                }
                let mid = format!(
                    "<{}>",
                    seg.message_id.trim_matches(|c| c == '<' || c == '>')
                );
                let id = work_meta.len();
                work_meta.push(RecoverySegMeta {
                    vol_idx,
                    seg_number: seg.seg_number,
                    declared_bytes: seg.declared_bytes,
                });
                work_items.push(DynamicWorkItem {
                    item: FetchWorkItem {
                        id,
                        message_id: mid,
                        expected_bytes: seg.declared_bytes as usize,
                    },
                    group: grp.clone(),
                    excluded_servers: Vec::new(),
                });
            }
        }

        let selected_segments = work_items.len();
        let selected_bytes: u64 = work_meta.iter().map(|m| m.declared_bytes).sum();
        tracing::info!(
            component = "par2",
            nzo_id = %self.nzo_id,
            set_id = %ctx.set_id_short,
            round = ctx.batch_round,
            needed_slices = ctx.want_slices,
            candidate_vols = ctx.candidate_vols_now,
            candidate_slices_total = ctx.candidate_slices_now,
            selected_vols = %format_selected_par2_vols(&batch_vols),
            selected_segments,
            selected_bytes,
            "PAR2 recovery fetch started"
        );

        if !work_items.is_empty() {
            let batch_bytes = selected_bytes;
            progress
                .selected_bytes
                .fetch_add(batch_bytes, Ordering::Relaxed);
            if !progress.active.swap(true, Ordering::AcqRel) {
                let _ = self.store.bump_history_update();
            }
            let total_items = work_items.len();
            let chan_cap = total_items.clamp(32, 512);
            let (work_tx, work_rx) = mpsc::channel::<DynamicWorkItem>(chan_cap);
            let (res_tx, mut res_rx) = mpsc::channel::<FetchWorkResult>(chan_cap);
            let control = StreamControl::new();

            let shutdown_flag = Arc::clone(&self.shutdown_requested);
            let shutdown_ctrl = control.clone();
            let shutdown_watcher = tokio::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_millis(10));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    interval.tick().await;
                    if shutdown_flag.load(Ordering::Acquire) {
                        shutdown_ctrl.request_abort();
                        break;
                    }
                }
            });

            let feeder_ctrl = control.clone();
            let feeder = tokio::spawn(async move {
                for w in work_items {
                    if feeder_ctrl.is_stop_sending() || work_tx.send(w).await.is_err() {
                        break;
                    }
                }
            });

            let stream_opts = FetchStreamOptions {
                group: default_group,
                post_date: self.post_date,
                excluded_servers: HashSet::new(),
                max_connections: total_items.max(1),
                decode_yenc: true,
                high_priority: true,
            };
            let pool = Arc::clone(&self.pool);
            let stream_ctrl = control.clone();
            let stream_handle = tokio::spawn(async move {
                pool.fetch_stream_dynamic(work_rx, stream_opts, res_tx, stream_ctrl)
                    .await
            });

            let mut stream_pause: Option<Par2FetchPause> = None;
            let mut deferred_par2_fallback: Option<(String, String, u64)> = None;
            let mut stream_summary = nzbrush_nntp::pool::FetchStreamSummary::default();

            while let Some(res) = res_rx.recv().await {
                if self.shutdown_requested.load(Ordering::Acquire) {
                    control.request_abort();
                    break;
                }
                let Some(meta) = work_meta.get(res.id) else {
                    continue;
                };
                let vol_name = batch_vols[meta.vol_idx].filename.as_str();
                let wire_bytes = res.wire_bytes;

                if let Err(
                    NntpError::ConnectionLimit(ref reason)
                    | NntpError::TemporaryAuthUnavailable(ref reason)
                    | NntpError::ProviderDeferred(ref reason),
                ) = res.outcome
                {
                    let srv = if res.provider_id.is_empty() {
                        "NNTP provider".to_string()
                    } else {
                        res.provider_id.clone()
                    };
                    vol_segs_err[meta.vol_idx] += 1;
                    vol_per_server[meta.vol_idx]
                        .entry(srv.clone())
                        .or_default()
                        .err += 1;
                    acc.overall_per_server.entry(srv.clone()).or_default().err += 1;
                    tracing::trace!(
                        component = "par2",
                        nzo_id = %self.nzo_id,
                        server = %srv,
                        volume = %vol_name,
                        seg = meta.seg_number,
                        outcome = "provider_limit",
                        reason = %reason,
                        "PAR2 recovery segment deferred/limited"
                    );
                    let scope = self.pool.wait_scope_for_server_name(&srv);
                    if scope == ProviderWaitScope::JobOnly {
                        if deferred_par2_fallback.is_none() {
                            let epoch = self.pool.provider_success_epoch(&srv);
                            deferred_par2_fallback = Some((srv, reason.clone(), epoch));
                        }
                        continue;
                    }
                    let success_epoch_at_failure = self.pool.provider_success_epoch(&srv);
                    let (retry_after_secs, manual_resume_required, wave_id) =
                        self.pool.next_escalated_pause_for_server_name(&srv);
                    stream_pause = Some(Par2FetchPause::TemporaryLimit(
                        TemporaryProviderUnavailable {
                            server_name: srv,
                            reason: reason.clone(),
                            retry_after_secs,
                            manual_resume_required,
                            scope,
                            wave_id,
                            from_active_backoff: false,
                            success_epoch_at_failure,
                            single_retry_only: false,
                        },
                    ));
                    control.request_stop_sending();
                    break;
                }
                if let Err(NntpError::AuthFailed(ref reason)) = res.outcome {
                    let srv = if res.provider_id.is_empty() {
                        "NNTP provider".to_string()
                    } else {
                        res.provider_id.clone()
                    };
                    vol_segs_err[meta.vol_idx] += 1;
                    vol_per_server[meta.vol_idx]
                        .entry(srv.clone())
                        .or_default()
                        .err += 1;
                    acc.overall_per_server.entry(srv.clone()).or_default().err += 1;
                    tracing::trace!(
                        component = "par2",
                        nzo_id = %self.nzo_id,
                        server = %srv,
                        volume = %vol_name,
                        seg = meta.seg_number,
                        outcome = "auth_failed",
                        reason = %reason,
                        "PAR2 recovery segment auth failed"
                    );
                    stream_pause = Some(Par2FetchPause::AuthFailure(ProviderAuthFailure {
                        server_name: srv,
                        reason: reason.clone(),
                    }));
                    control.request_stop_sending();
                    break;
                }

                let primary_srv = res.provider_id.clone();
                let decoded_frame: Option<YencFrame> = match (res.outcome, res.decoded) {
                    (Ok(_), Some(Ok(frame))) => {
                        let srv = if primary_srv.is_empty() {
                            "unknown".to_string()
                        } else {
                            primary_srv
                        };
                        vol_segs_ok[meta.vol_idx] += 1;
                        let v_entry = vol_per_server[meta.vol_idx].entry(srv.clone()).or_default();
                        v_entry.ok += 1;
                        v_entry.wire_bytes = v_entry.wire_bytes.saturating_add(wire_bytes);
                        let o_entry = acc.overall_per_server.entry(srv.clone()).or_default();
                        o_entry.ok += 1;
                        o_entry.wire_bytes = o_entry.wire_bytes.saturating_add(wire_bytes);
                        tracing::trace!(
                            component = "par2",
                            nzo_id = %self.nzo_id,
                            server = %srv,
                            volume = %vol_name,
                            seg = meta.seg_number,
                            decoded_bytes = frame.data.len(),
                            wire_bytes,
                            outcome = "ok",
                            "PAR2 recovery segment fetched"
                        );
                        Some(frame)
                    }
                    (Ok(raw), None) => {
                        let srv = if primary_srv.is_empty() {
                            "unknown".to_string()
                        } else {
                            primary_srv
                        };
                        match decode_yenc(&raw) {
                            Ok(frame) => {
                                vol_segs_ok[meta.vol_idx] += 1;
                                let v_entry =
                                    vol_per_server[meta.vol_idx].entry(srv.clone()).or_default();
                                v_entry.ok += 1;
                                v_entry.wire_bytes = v_entry.wire_bytes.saturating_add(wire_bytes);
                                let o_entry =
                                    acc.overall_per_server.entry(srv.clone()).or_default();
                                o_entry.ok += 1;
                                o_entry.wire_bytes = o_entry.wire_bytes.saturating_add(wire_bytes);
                                tracing::trace!(
                                    component = "par2",
                                    nzo_id = %self.nzo_id,
                                    server = %srv,
                                    volume = %vol_name,
                                    seg = meta.seg_number,
                                    decoded_bytes = frame.data.len(),
                                    wire_bytes,
                                    outcome = "ok",
                                    "PAR2 recovery segment fetched"
                                );
                                Some(frame)
                            }
                            Err(e) => {
                                vol_segs_err[meta.vol_idx] += 1;
                                let v_entry =
                                    vol_per_server[meta.vol_idx].entry(srv.clone()).or_default();
                                v_entry.err += 1;
                                v_entry.wire_bytes = v_entry.wire_bytes.saturating_add(wire_bytes);
                                let o_entry =
                                    acc.overall_per_server.entry(srv.clone()).or_default();
                                o_entry.err += 1;
                                o_entry.wire_bytes = o_entry.wire_bytes.saturating_add(wire_bytes);
                                tracing::trace!(
                                    component = "par2",
                                    nzo_id = %self.nzo_id,
                                    server = %srv,
                                    volume = %vol_name,
                                    seg = meta.seg_number,
                                    outcome = "yenc_error",
                                    reason = %e,
                                    "PAR2 recovery segment yEnc decode failed"
                                );
                                None
                            }
                        }
                    }
                    (Ok(_), Some(Err(e))) => {
                        let srv = if primary_srv.is_empty() {
                            "unknown".to_string()
                        } else {
                            primary_srv
                        };
                        vol_segs_err[meta.vol_idx] += 1;
                        let v_entry = vol_per_server[meta.vol_idx].entry(srv.clone()).or_default();
                        v_entry.err += 1;
                        v_entry.wire_bytes = v_entry.wire_bytes.saturating_add(wire_bytes);
                        let o_entry = acc.overall_per_server.entry(srv.clone()).or_default();
                        o_entry.err += 1;
                        o_entry.wire_bytes = o_entry.wire_bytes.saturating_add(wire_bytes);
                        tracing::debug!(
                            component = "par2",
                            nzo_id = %self.nzo_id,
                            server = %srv,
                            volume = %vol_name,
                            seg = meta.seg_number,
                            outcome = "yenc_error",
                            reason = %e,
                            "PAR2 recovery segment yEnc decode failed"
                        );
                        None
                    }
                    (Err(NntpError::CorruptPayload(reason)), _) => {
                        let srv = if primary_srv.is_empty() {
                            "unknown".to_string()
                        } else {
                            primary_srv
                        };
                        vol_segs_err[meta.vol_idx] += 1;
                        let v_entry = vol_per_server[meta.vol_idx].entry(srv.clone()).or_default();
                        v_entry.err += 1;
                        v_entry.wire_bytes = v_entry.wire_bytes.saturating_add(wire_bytes);
                        let o_entry = acc.overall_per_server.entry(srv.clone()).or_default();
                        o_entry.err += 1;
                        o_entry.wire_bytes = o_entry.wire_bytes.saturating_add(wire_bytes);
                        tracing::debug!(
                            component = "par2",
                            nzo_id = %self.nzo_id,
                            server = %srv,
                            volume = %vol_name,
                            seg = meta.seg_number,
                            outcome = "corrupt_payload",
                            reason = %reason,
                            "PAR2 recovery segment corrupt across all providers"
                        );
                        None
                    }
                    (Err(NntpError::ArticleNotFound), _) => {
                        let srv = if primary_srv.is_empty() {
                            "all_servers".to_string()
                        } else {
                            primary_srv
                        };
                        vol_segs_missing[meta.vol_idx] += 1;
                        vol_per_server[meta.vol_idx]
                            .entry(srv.clone())
                            .or_default()
                            .missing += 1;
                        acc.overall_per_server
                            .entry(srv.clone())
                            .or_default()
                            .missing += 1;
                        tracing::trace!(
                            component = "par2",
                            nzo_id = %self.nzo_id,
                            server = %srv,
                            volume = %vol_name,
                            seg = meta.seg_number,
                            outcome = "missing_430",
                            "PAR2 recovery segment missing (430)"
                        );
                        None
                    }
                    (Err(err), _) => {
                        let srv = if primary_srv.is_empty() {
                            "unknown".to_string()
                        } else {
                            primary_srv
                        };
                        vol_segs_err[meta.vol_idx] += 1;
                        let v_entry = vol_per_server[meta.vol_idx].entry(srv.clone()).or_default();
                        v_entry.err += 1;
                        v_entry.wire_bytes = v_entry.wire_bytes.saturating_add(wire_bytes);
                        let o_entry = acc.overall_per_server.entry(srv.clone()).or_default();
                        o_entry.err += 1;
                        o_entry.wire_bytes = o_entry.wire_bytes.saturating_add(wire_bytes);
                        tracing::trace!(
                            component = "par2",
                            nzo_id = %self.nzo_id,
                            server = %srv,
                            volume = %vol_name,
                            seg = meta.seg_number,
                            outcome = "error",
                            reason = %err,
                            "PAR2 recovery segment fetch error"
                        );
                        None
                    }
                };
                progress
                    .done_bytes
                    .fetch_add(meta.declared_bytes, Ordering::Relaxed);
                if decoded_frame.is_none() {
                    progress
                        .missing_bytes
                        .fetch_add(meta.declared_bytes, Ordering::Relaxed);
                    progress
                        .failed_recovery_bytes
                        .fetch_add(meta.declared_bytes, Ordering::Relaxed);
                }

                if let Some(frame) = decoded_frame {
                    let decoded_len = frame.data.len() as u64;
                    let missing_part_crc = frame.declared_part_crc32.is_none();
                    if let Ok(accepted_new) = assemblers[meta.vol_idx].write_segment(
                        meta.seg_number,
                        frame.offset,
                        frame.data,
                        frame.actual_crc32,
                        frame.total_size,
                        frame.declared_file_crc32,
                    ) {
                        if missing_part_crc {
                            assemblers[meta.vol_idx].mark_missing_part_crc();
                        }
                        verified_batches[meta.vol_idx].push((
                            meta.seg_number,
                            frame.offset,
                            decoded_len,
                            frame.actual_crc32,
                        ));
                        if accepted_new {
                            vol_bytes[meta.vol_idx] =
                                vol_bytes[meta.vol_idx].saturating_add(decoded_len);
                        }
                    }
                }
            }

            drop(res_rx);
            let _ = feeder.await;
            if let Ok(summary) = stream_handle.await {
                self.push_provider_warnings(&summary.provider_warnings);
                if stream_pause.is_none() {
                    if let Some(rf) = summary.required_failure.clone() {
                        stream_pause = Some(Par2FetchPause::RequiredServer(rf));
                    } else if let Some(tu) = summary.temporary_unavailable.clone().or_else(|| {
                        deferred_par2_fallback.map(|(srv, reason, success_epoch_at_failure)| {
                            let (retry_after_secs, manual_resume_required, wave_id) =
                                self.pool.next_escalated_pause_for_server_name(&srv);
                            let scope = self.pool.wait_scope_for_server_name(&srv);
                            TemporaryProviderUnavailable {
                                server_name: srv,
                                reason,
                                retry_after_secs,
                                manual_resume_required,
                                scope,
                                wave_id,
                                from_active_backoff: false,
                                success_epoch_at_failure,
                                single_retry_only: false,
                            }
                        })
                    }) {
                        stream_pause = Some(Par2FetchPause::TemporaryLimit(tu));
                    } else if let Some(af) = summary.auth_failure.clone() {
                        stream_pause = Some(Par2FetchPause::AuthFailure(af));
                    }
                }
                stream_summary = summary;
            }
            shutdown_watcher.abort();

            if self.shutdown_requested.load(Ordering::Acquire) {
                tracing::info!(
                    component = "par2",
                    nzo_id = %self.nzo_id,
                    set_id = %ctx.set_id_short,
                    complete_volumes = acc.complete_volumes,
                    partial_volumes = acc.partial_volumes,
                    failed_volumes = acc.failed_volumes,
                    fetched_slices = acc.fetched_slices,
                    bytes_downloaded = acc.total_fetched_bytes,
                    elapsed_ms = ctx.fetch_start.elapsed().as_millis() as u64,
                    per_server = %format_par2_server_counts(&acc.overall_per_server),
                    pause_reason = "shutdown_or_cancelled",
                    "PAR2 recovery fetch aborted"
                );
                return Err(NzbError::Cancelled);
            }

            if let Some(pause) = stream_pause {
                let pause_desc = describe_par2_pause(&pause);
                // Persist any verified segments already fetched, but do NOT mark incomplete
                // volumes completed so they resume cleanly once the provider recovers.
                for (vol_idx, (vol, mut asm)) in batch_vols.into_iter().zip(assemblers).enumerate()
                {
                    let vbatch = &verified_batches[vol_idx];
                    let vbytes = vol_bytes[vol_idx];
                    if asm.has_unverified_part_crc() || asm.declared_file_crc_conflicted() {
                        let _ = self.store.update_job_file_crc_flags(
                            &self.nzo_id,
                            vol.file_index,
                            asm.has_unverified_part_crc(),
                            asm.declared_file_crc_conflicted(),
                        );
                    }
                    if !vbatch.is_empty() || vbytes > 0 {
                        let _ = self.store.mark_segments_verified_batch(
                            &self.nzo_id,
                            vol.file_index,
                            vbatch,
                            vbytes,
                        );
                    }
                    let total_verified = vol_prior_verified[vol_idx] + vbatch.len();
                    if total_verified >= vol_expected_segs[vol_idx]
                        && vol_expected_segs[vol_idx] > 0
                        && asm.finalize().is_ok()
                    {
                        let _ = self.store.update_job_file_meta(
                            &self.nzo_id,
                            vol.file_index,
                            asm.total_size(),
                            asm.declared_file_crc32(),
                            true,
                        );
                    } else if !vbatch.is_empty() {
                        let _ = asm.flush_all();
                        let _ = self.store.update_job_file_meta(
                            &self.nzo_id,
                            vol.file_index,
                            asm.total_size(),
                            asm.declared_file_crc32(),
                            false,
                        );
                    }
                }
                tracing::warn!(
                    component = "par2",
                    nzo_id = %self.nzo_id,
                    set_id = %ctx.set_id_short,
                    complete_volumes = acc.complete_volumes,
                    partial_volumes = acc.partial_volumes,
                    failed_volumes = acc.failed_volumes,
                    fetched_slices = acc.fetched_slices,
                    bytes_downloaded = acc.total_fetched_bytes,
                    elapsed_ms = ctx.fetch_start.elapsed().as_millis() as u64,
                    per_server = %format_par2_server_counts(&acc.overall_per_server),
                    pause_reason = %pause_desc,
                    "PAR2 recovery fetch paused/deferred"
                );
                *self.paused_outcome.lock() = Some(pause);
                return Err(NzbError::Cancelled);
            }
            let _ = stream_summary;
        }

        let mut vol_log_metas: Vec<Par2VolLogMeta> = Vec::with_capacity(batch_vols.len());
        let mut disk_targets: Vec<(usize, PathBuf, bool)> = Vec::with_capacity(batch_vols.len());

        for (vol_idx, (vol, mut asm)) in batch_vols.into_iter().zip(assemblers).enumerate() {
            let vbatch = &verified_batches[vol_idx];
            let vbytes = vol_bytes[vol_idx];
            if asm.has_unverified_part_crc() || asm.declared_file_crc_conflicted() {
                let _ = self.store.update_job_file_crc_flags(
                    &self.nzo_id,
                    vol.file_index,
                    asm.has_unverified_part_crc(),
                    asm.declared_file_crc_conflicted(),
                );
            }
            if !vbatch.is_empty() || vbytes > 0 {
                let _ = self.store.mark_segments_verified_batch(
                    &self.nzo_id,
                    vol.file_index,
                    vbatch,
                    vbytes,
                );
                acc.total_fetched_bytes = acc.total_fetched_bytes.saturating_add(vbytes);
            }

            let segments_ok = vol_prior_verified[vol_idx] + vol_segs_ok[vol_idx];
            let segments_missing = vol_segs_missing[vol_idx];
            let segments_err = vol_segs_err[vol_idx];
            let segments_total = vol_expected_segs[vol_idx];
            let expected_bytes = asm.total_size().unwrap_or(vol.declared_bytes);
            let per_server = format_par2_server_counts(&vol_per_server[vol_idx]);

            let (status, bytes_written) = if asm.finalize().is_ok() {
                let _ = self.store.update_job_file_meta(
                    &self.nzo_id,
                    vol.file_index,
                    asm.total_size(),
                    asm.declared_file_crc32(),
                    true,
                );
                let disk_bytes = std::fs::metadata(&vol_paths[vol_idx])
                    .map(|m| m.len())
                    .unwrap_or(vbytes);
                disk_targets.push((vol_idx, vol_paths[vol_idx].clone(), true));
                acc.complete_volumes += 1;
                ("complete", disk_bytes)
            } else {
                let _ = asm.flush_all();
                asm.close_open_file();
                let disk_bytes = std::fs::metadata(&vol_paths[vol_idx])
                    .ok()
                    .filter(|m| m.is_file())
                    .map(|m| m.len())
                    .unwrap_or(0);
                if disk_bytes > 0 {
                    if !vbatch.is_empty() {
                        let _ = self.store.update_job_file_meta(
                            &self.nzo_id,
                            vol.file_index,
                            asm.total_size(),
                            asm.declared_file_crc32(),
                            false,
                        );
                    }
                    disk_targets.push((vol_idx, vol_paths[vol_idx].clone(), false));
                    acc.partial_volumes += 1;
                    ("partial", disk_bytes)
                } else {
                    acc.failed_volumes += 1;
                    ("failed", 0)
                }
            };
            vol_log_metas.push(Par2VolLogMeta {
                filename: vol.filename,
                status,
                segments_ok,
                segments_missing,
                segments_err,
                segments_total,
                bytes_written,
                expected_bytes,
                per_server,
            });
        }

        Ok(Par2FetchBatchResult {
            vol_log_metas,
            disk_targets,
        })
    }
}

impl Par2VolumeFetcher for EnginePar2Fetcher {
    async fn fetch_recovery_volumes(
        &self,
        target_set_id: [u8; 16],
        needed_slices: usize,
    ) -> Result<Par2RecoveryFetchReport> {
        let fetch_start = Instant::now();
        let set_id_short = format!(
            "{:02x}{:02x}{:02x}{:02x}",
            target_set_id[0], target_set_id[1], target_set_id[2], target_set_id[3]
        );
        let cfg = self.cfg.clone();
        let files = self.store.get_job_files(&self.nzo_id)?;
        let _fetch_active = FetchActiveGuard(&self.progress, &self.store);
        self.init_fetch_progress(&files)?;
        let all_remaining: Vec<JobFileRecord> = files
            .into_iter()
            .filter(|f| !f.deleted && f.is_par2_recovery && !f.completed)
            .collect();

        // Prioritize recovery volumes whose base stem matches an already-downloaded `.par2`
        // file belonging to `target_set_id` so multi-set jobs fetch only the needed set first.
        let work_dir_stems = self.work_dir.clone();
        let target_stems = tokio::task::spawn_blocking(move || {
            find_par2_stems_for_set(&work_dir_stems, target_set_id)
        })
        .await
        .unwrap_or_default();
        let mut matching_vols: Vec<JobFileRecord> = Vec::new();
        let mut fallback_vols: Vec<JobFileRecord> = Vec::new();
        for vol in all_remaining {
            let matches_stem =
                par2_base_stem(&vol.filename).is_some_and(|s| target_stems.contains(&s));
            if matches_stem {
                matching_vols.push(vol);
            } else {
                fallback_vols.push(vol);
            }
        }
        // Sort smallest recovery volumes first within each tier to minimize wasted transfer
        matching_vols.sort_by_key(|f| f.declared_bytes);
        fallback_vols.sort_by_key(|f| f.declared_bytes);

        let initial_candidate_vols = matching_vols.len() + fallback_vols.len();

        if initial_candidate_vols == 0 {
            tracing::info!(
                component = "par2",
                nzo_id = %self.nzo_id,
                set_id = %set_id_short,
                needed_slices,
                candidate_vols = 0usize,
                candidate_slices_total = 0usize,
                "PAR2 recovery fetch skipped: no undownloaded recovery volumes remain"
            );
        }

        let mut acc = Par2FetchAccum::default();
        let mut batch_round = 0usize;

        while !matching_vols.is_empty() || !fallback_vols.is_empty() {
            if acc.fetched_slices >= needed_slices
                && (acc.complete_volumes > 0 || acc.partial_volumes > 0)
            {
                break;
            }
            if self.shutdown_requested.load(Ordering::Acquire) {
                tracing::info!(
                    component = "par2",
                    nzo_id = %self.nzo_id,
                    set_id = %set_id_short,
                    complete_volumes = acc.complete_volumes,
                    partial_volumes = acc.partial_volumes,
                    failed_volumes = acc.failed_volumes,
                    fetched_slices = acc.fetched_slices,
                    bytes_downloaded = acc.total_fetched_bytes,
                    elapsed_ms = fetch_start.elapsed().as_millis() as u64,
                    per_server = %format_par2_server_counts(&acc.overall_per_server),
                    pause_reason = "shutdown_or_cancelled",
                    "PAR2 recovery fetch aborted"
                );
                return Err(NzbError::Cancelled);
            }

            let candidate_vols_now = matching_vols.len() + fallback_vols.len();
            let candidate_slices_now: usize = matching_vols
                .iter()
                .chain(fallback_vols.iter())
                .filter_map(|v| parse_par2_volume_slice_count(&v.filename))
                .sum();
            let want_slices = needed_slices.saturating_sub(acc.fetched_slices).max(1);
            let active_pool = if !matching_vols.is_empty() {
                &mut matching_vols
            } else {
                &mut fallback_vols
            };
            let batch_vols = select_recovery_volume_batch(active_pool, want_slices);
            if batch_vols.is_empty() {
                break;
            }
            batch_round += 1;

            let batch_ctx = Par2FetchBatchCtx {
                cfg: &cfg,
                set_id_short: &set_id_short,
                batch_round,
                want_slices,
                candidate_vols_now,
                candidate_slices_now,
                fetch_start,
            };
            let batch_res = self
                .fetch_volume_batch(batch_vols, &batch_ctx, &mut acc)
                .await?;
            let vol_log_metas = batch_res.vol_log_metas;
            let slice_count_targets = batch_res.disk_targets;

            // Count ONLY recovery slices belonging to `target_set_id` (multi-set PAR2 support)
            // off the Tokio async worker thread: finalized complete volumes use the fast
            // header-only scanner, while partial volumes verify packet MD5s so truncated or
            // sparse-holed files cannot falsely report usable recovery blocks.
            let mut per_vol_usable: Vec<usize> = vec![0usize; vol_log_metas.len()];
            if !slice_count_targets.is_empty() {
                let span = tracing::Span::current();
                let counted_per_vol = tokio::task::spawn_blocking(move || {
                    let _enter = span.enter();
                    slice_count_targets
                        .into_iter()
                        .map(|(idx, path, is_complete)| {
                            let slices = if is_complete {
                                count_recovery_slices_for_set(
                                    std::slice::from_ref(&path),
                                    target_set_id,
                                )
                            } else {
                                count_verified_recovery_slices_for_set(
                                    std::slice::from_ref(&path),
                                    target_set_id,
                                )
                            };
                            (idx, slices)
                        })
                        .collect::<Vec<(usize, usize)>>()
                })
                .await
                .unwrap_or_default();
                let mut batch_counted = 0usize;
                for (idx, slices) in counted_per_vol {
                    if let Some(slot) = per_vol_usable.get_mut(idx) {
                        *slot = slices;
                    }
                    batch_counted = batch_counted.saturating_add(slices);
                }
                acc.fetched_slices = acc.fetched_slices.saturating_add(batch_counted);
            }

            for (vol_idx, meta) in vol_log_metas.iter().enumerate() {
                let usable_slices = per_vol_usable[vol_idx];
                if meta.status == "complete" {
                    tracing::debug!(
                        component = "par2",
                        nzo_id = %self.nzo_id,
                        set_id = %set_id_short,
                        filename = %meta.filename,
                        status = meta.status,
                        segments_ok = meta.segments_ok,
                        segments_missing = meta.segments_missing,
                        segments_err = meta.segments_err,
                        segments_total = meta.segments_total,
                        bytes_written = meta.bytes_written,
                        expected_bytes = meta.expected_bytes,
                        usable_slices,
                        per_server = %meta.per_server,
                        "PAR2 recovery volume fetched"
                    );
                } else {
                    tracing::warn!(
                        component = "par2",
                        nzo_id = %self.nzo_id,
                        set_id = %set_id_short,
                        filename = %meta.filename,
                        status = meta.status,
                        segments_ok = meta.segments_ok,
                        segments_missing = meta.segments_missing,
                        segments_err = meta.segments_err,
                        segments_total = meta.segments_total,
                        bytes_written = meta.bytes_written,
                        expected_bytes = meta.expected_bytes,
                        usable_slices,
                        per_server = %meta.per_server,
                        "PAR2 recovery volume incomplete or failed"
                    );
                }
            }
        }

        if initial_candidate_vols > 0 {
            tracing::info!(
                component = "par2",
                nzo_id = %self.nzo_id,
                set_id = %set_id_short,
                needed_slices,
                complete_volumes = acc.complete_volumes,
                partial_volumes = acc.partial_volumes,
                failed_volumes = acc.failed_volumes,
                fetched_slices = acc.fetched_slices,
                bytes_downloaded = acc.total_fetched_bytes,
                elapsed_ms = fetch_start.elapsed().as_millis() as u64,
                per_server = %format_par2_server_counts(&acc.overall_per_server),
                "PAR2 recovery fetch finished"
            );
        }

        Ok(Par2RecoveryFetchReport {
            complete_volumes: acc.complete_volumes,
            partial_volumes: acc.partial_volumes,
            failed_volumes: acc.failed_volumes,
            bytes_downloaded: acc.total_fetched_bytes,
        })
    }

    async fn fetch_missing_index_volumes(
        &self,
        discovered_set_ids: &HashSet<[u8; 16]>,
    ) -> Result<Par2RecoveryFetchReport> {
        let files = self.store.get_job_files(&self.nzo_id)?;
        let all_remaining: Vec<JobFileRecord> = files
            .iter()
            .filter(|f| !f.deleted && f.is_par2_recovery && !f.completed)
            .cloned()
            .collect();
        if all_remaining.is_empty() {
            return Ok(Par2RecoveryFetchReport::default());
        }

        let coverage = if discovered_set_ids.is_empty() {
            DiscoveredPar2Coverage {
                stems: HashSet::new(),
                obfuscated_par2_names: HashSet::new(),
                protected_filenames_lower: HashSet::new(),
            }
        } else {
            let work_dir_stems = self.work_dir.clone();
            let set_ids_owned = discovered_set_ids.clone();
            tokio::task::spawn_blocking(move || {
                inspect_discovered_par2_coverage(&work_dir_stems, &set_ids_owned, true)
            })
            .await
            .unwrap_or(DiscoveredPar2Coverage {
                stems: HashSet::new(),
                obfuscated_par2_names: HashSet::new(),
                protected_filenames_lower: HashSet::new(),
            })
        };

        // Base `.par2` stems declared in the NZB: if one failed to produce a discovered set
        // (i.e. not in `coverage.stems`), always bootstrap from its deferred `.vol` files.
        let base_par2_stems: HashSet<String> = files
            .iter()
            .filter(|f| !f.deleted && f.is_par2 && !f.is_par2_recovery)
            .filter_map(|f| par2_base_stem(&f.filename))
            .collect();

        // When an index file had an obfuscated non-`.par2` name (e.g. `idx_blob.bin` alongside
        // deferred `volume.vol00+04.par2`), `coverage.stems` will not contain `"volume"`, yet all
        // job data files are already covered by the loaded obfuscated PAR2 set. Only bootstrap
        // stemless/no-base-par2 recovery groups when no sets were discovered yet or when at least
        // one non-PAR2 data file is still uncovered by the discovered obfuscated PAR2 set(s).
        let has_uncovered_data_file = discovered_set_ids.is_empty()
            || coverage.obfuscated_par2_names.is_empty()
            || files.iter().any(|f| {
                if f.deleted || f.is_par2 || f.is_par2_recovery {
                    return false;
                }
                let lower = f.filename.to_ascii_lowercase();
                !coverage.obfuscated_par2_names.contains(&lower)
                    && !coverage.protected_filenames_lower.contains(&lower)
            });

        let mut uncovered_groups: BTreeMap<String, Vec<JobFileRecord>> = BTreeMap::new();
        for vol in all_remaining {
            let stem = par2_base_stem(&vol.filename)
                .unwrap_or_else(|| vol.filename.trim().to_ascii_lowercase());
            if coverage.stems.contains(&stem) {
                continue;
            }
            if !base_par2_stems.contains(&stem) && !has_uncovered_data_file {
                continue;
            }
            uncovered_groups.entry(stem).or_default().push(vol);
        }
        if uncovered_groups.is_empty() {
            return Ok(Par2RecoveryFetchReport::default());
        }
        for group in uncovered_groups.values_mut() {
            group.sort_by_key(|f| (f.declared_bytes, f.file_index));
        }

        let fetch_start = Instant::now();
        let cfg = self.cfg.clone();
        let _fetch_active = FetchActiveGuard(&self.progress, &self.store);
        self.init_fetch_progress(&files)?;

        let stem_count = uncovered_groups.len();
        let mut acc = Par2FetchAccum::default();
        let mut batch_round = 0usize;

        for (stem, group) in uncovered_groups {
            let mut stem_disk_paths = find_existing_par2_files_for_stem(&self.work_dir, &stem);
            let total_group_vols = group.len();
            let total_group_slices: usize = group
                .iter()
                .filter_map(|v| parse_par2_volume_slice_count(&v.filename))
                .sum();
            let ctx_label = format!("bootstrap:{stem}");

            for (idx, vol) in group.into_iter().enumerate() {
                if self.shutdown_requested.load(Ordering::Acquire) {
                    tracing::info!(
                        component = "par2",
                        nzo_id = %self.nzo_id,
                        set_id = %ctx_label,
                        complete_volumes = acc.complete_volumes,
                        partial_volumes = acc.partial_volumes,
                        failed_volumes = acc.failed_volumes,
                        bytes_downloaded = acc.total_fetched_bytes,
                        elapsed_ms = fetch_start.elapsed().as_millis() as u64,
                        per_server = %format_par2_server_counts(&acc.overall_per_server),
                        pause_reason = "shutdown_or_cancelled",
                        "PAR2 missing-index bootstrap aborted"
                    );
                    return Err(NzbError::Cancelled);
                }

                batch_round += 1;
                let batch_ctx = Par2FetchBatchCtx {
                    cfg: &cfg,
                    set_id_short: &ctx_label,
                    batch_round,
                    want_slices: 1,
                    candidate_vols_now: total_group_vols.saturating_sub(idx),
                    candidate_slices_now: total_group_slices,
                    fetch_start,
                };
                let batch_res = self
                    .fetch_volume_batch(vec![vol], &batch_ctx, &mut acc)
                    .await?;

                let mut discovered_complete = false;
                if let Some((_, path, _)) = batch_res.disk_targets.first() {
                    if !stem_disk_paths.contains(path) {
                        stem_disk_paths.push(path.clone());
                    }
                    let check_paths = stem_disk_paths.clone();
                    let span = tracing::Span::current();
                    discovered_complete = tokio::task::spawn_blocking(move || {
                        let _enter = span.enter();
                        load_par2_metadata_files(&check_paths)
                            .ok()
                            .is_some_and(|sets| {
                                sets.values()
                                    .any(crate::postproc::par2_set_has_complete_index)
                            })
                    })
                    .await
                    .unwrap_or(false);
                }

                for meta in &batch_res.vol_log_metas {
                    if meta.status == "complete" {
                        tracing::debug!(
                            component = "par2",
                            nzo_id = %self.nzo_id,
                            set_id = %ctx_label,
                            filename = %meta.filename,
                            status = meta.status,
                            segments_ok = meta.segments_ok,
                            segments_missing = meta.segments_missing,
                            segments_err = meta.segments_err,
                            segments_total = meta.segments_total,
                            bytes_written = meta.bytes_written,
                            expected_bytes = meta.expected_bytes,
                            discovered_complete,
                            per_server = %meta.per_server,
                            "PAR2 missing-index bootstrap volume fetched"
                        );
                    } else {
                        tracing::warn!(
                            component = "par2",
                            nzo_id = %self.nzo_id,
                            set_id = %ctx_label,
                            filename = %meta.filename,
                            status = meta.status,
                            segments_ok = meta.segments_ok,
                            segments_missing = meta.segments_missing,
                            segments_err = meta.segments_err,
                            segments_total = meta.segments_total,
                            bytes_written = meta.bytes_written,
                            expected_bytes = meta.expected_bytes,
                            discovered_complete,
                            per_server = %meta.per_server,
                            "PAR2 missing-index bootstrap volume incomplete or failed"
                        );
                    }
                }

                if discovered_complete {
                    tracing::info!(
                        component = "par2",
                        nzo_id = %self.nzo_id,
                        stem = %stem,
                        "PAR2 missing-index bootstrap discovered complete PAR2 index for stem"
                    );
                    break;
                }
            }
        }

        tracing::info!(
            component = "par2",
            nzo_id = %self.nzo_id,
            uncovered_stems = stem_count,
            complete_volumes = acc.complete_volumes,
            partial_volumes = acc.partial_volumes,
            failed_volumes = acc.failed_volumes,
            bytes_downloaded = acc.total_fetched_bytes,
            elapsed_ms = fetch_start.elapsed().as_millis() as u64,
            per_server = %format_par2_server_counts(&acc.overall_per_server),
            "PAR2 missing-index bootstrap finished"
        );

        Ok(Par2RecoveryFetchReport {
            complete_volumes: acc.complete_volumes,
            partial_volumes: acc.partial_volumes,
            failed_volumes: acc.failed_volumes,
            bytes_downloaded: acc.total_fetched_bytes,
        })
    }
}
