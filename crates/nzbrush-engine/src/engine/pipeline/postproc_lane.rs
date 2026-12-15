//! Fast-lane post-processing selection, atomic job claim, and background queue worker loop.
//!
//! Keeps lightweight post-processing jobs (publish-only `PostProcessLevel::Download` or jobs whose
//! `DirectUnpack` completed cleanly with zero missing segments and no custom script) from waiting
//! behind a long-running PAR2 repair or full archive unpack occupying the standard PP worker.

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum QueueWorkerKind {
    Download,
    PostProc,
    FastPostProc,
}

impl QueueWorkerKind {
    fn log_labels(self) -> (&'static str, &'static str) {
        match self {
            Self::Download => (
                "download",
                "Download worker loop error; backing off before retry",
            ),
            Self::PostProc => (
                "postproc",
                "Post-processing worker loop error; backing off before retry",
            ),
            Self::FastPostProc => (
                "fast_postproc",
                "Fast-lane post-processing worker loop error; backing off before retry",
            ),
        }
    }
}

pub(super) fn has_custom_pp_script(script: &str) -> bool {
    let s = script.trim();
    !s.is_empty() && !s.eq_ignore_ascii_case("none") && !s.eq_ignore_ascii_case("default")
}

impl NzbEngine {
    fn is_job_fast_lane_eligible(&self, job: &JobRecord) -> bool {
        if has_custom_pp_script(&job.script) {
            return false;
        }
        if job.pp_level == PostProcessLevel::Download {
            return true;
        }
        self.pending_postproc
            .lock()
            .get(&job.nzo_id)
            .is_some_and(PendingPostProcData::is_fast_lane_eligible)
    }

    /// Pick the next job awaiting post-processing (`JobStatus::Verifying`) when PP is not paused.
    /// When `fast_lane_only` is `true`, only selects jobs that satisfy strict fast-lane criteria.
    pub(super) fn select_next_postproc_job(&self, fast_lane_only: bool) -> Result<Option<JobRecord>> {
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
                && (!fast_lane_only || self.is_job_fast_lane_eligible(&job))
            {
                return Ok(Some(job));
            }
        }
        Ok(None)
    }

    /// Atomically select and claim the next eligible post-processing job into `active_postproc_ids`
    /// and register its [`PostProcCancel`] handle before returning.
    ///
    /// If a sibling post-processing worker claims the selected `nzo_id` between selection and
    /// insertion, this retries selection immediately so remaining eligible jobs are never skipped.
    pub(super) fn claim_next_postproc_job(
        &self,
        fast_lane_only: bool,
    ) -> Result<Option<(JobRecord, PostProcCancel)>> {
        loop {
            let Some(job) = self.select_next_postproc_job(fast_lane_only)? else {
                return Ok(None);
            };
            let pp_cancel = PostProcCancel::default();
            let claimed = {
                let mut active = self.active_postproc_ids.lock();
                if active.insert(job.nzo_id.clone()) {
                    // The cancel handle is registered with the claim, before the History row shows
                    // the job as running, so a `cancel_pp` that sees it running always reaches it.
                    self.postproc_cancel
                        .lock()
                        .insert(job.nzo_id.clone(), pp_cancel.clone());
                    true
                } else {
                    false
                }
            };
            if claimed {
                return Ok(Some((job, pp_cancel)));
            }
        }
    }

    /// Execute the post-processing phase (verify -> repair -> unpack -> script -> publish)
    /// for the next job waiting in `JobStatus::Verifying`.
    /// Runs independently and concurrently with `download_next_job()`.
    pub async fn postproc_next_job(&self) -> Result<bool> {
        let Some((job, pp_cancel)) = self.claim_next_postproc_job(false)? else {
            self.check_idle_and_end_of_queue().await?;
            return Ok(false);
        };
        self.run_claimed_postproc_job(job, pp_cancel, false).await
    }

    /// Execute the post-processing phase for the next fast-lane-eligible job waiting in
    /// `JobStatus::Verifying` without waiting behind a heavy repair/unpack job on the standard lane.
    pub async fn postproc_next_fast_job(&self) -> Result<bool> {
        let Some((job, pp_cancel)) = self.claim_next_postproc_job(true)? else {
            self.check_idle_and_end_of_queue().await?;
            return Ok(false);
        };
        self.run_claimed_postproc_job(job, pp_cancel, true).await
    }

    pub(super) async fn run_queue_worker_loop(self: Arc<Self>, kind: QueueWorkerKind) {
        let (worker, err_msg) = kind.log_labels();
        loop {
            if self.is_shutdown_requested() {
                break;
            }
            self.check_timed_pause_expiry();
            let notified = self.queue_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let step = match kind {
                QueueWorkerKind::Download => self.download_next_job().await,
                QueueWorkerKind::PostProc => self.postproc_next_job().await,
                QueueWorkerKind::FastPostProc => self.postproc_next_fast_job().await,
            };
            match step {
                Ok(true) => continue,
                Ok(false) => {
                    if self
                        .wait_notified_or_shutdown(notified, Duration::from_secs(1))
                        .await
                    {
                        break;
                    }
                }
                Err(ref err) => {
                    let clean =
                        sanitize_error_paths_for_config(&err.to_string(), &self.config_snapshot());
                    tracing::warn!(
                        component = "pipeline",
                        worker,
                        error = %clean,
                        "{err_msg}"
                    );
                    if self.sleep_until_shutdown(Duration::from_millis(250)).await {
                        break;
                    }
                }
            }
        }
    }
}
