//! Fast-lane post-processing selection, atomic job claim, and background queue worker loop.
//!
//! Keeps lightweight post-processing jobs (publish-only `PostProcessLevel::Download` or jobs whose
//! `DirectUnpack` completed cleanly with zero missing segments and no custom script) from waiting
//! behind a long-running PAR2 repair or full archive unpack occupying the standard PP worker.

use super::*;
use nzbrush_core::config::PostprocStrategy;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum QueueWorkerKind {
    Download(usize),
    PostProc,
    ParallelPostProc,
    FastPostProc,
}

impl QueueWorkerKind {
    fn log_labels(self) -> (&'static str, &'static str) {
        match self {
            Self::Download(_) => (
                "download",
                "Download worker loop error; backing off before retry",
            ),
            Self::PostProc | Self::ParallelPostProc => (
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
    fn is_job_fast_lane_eligible(&self, job: &JobRecord, cfg: &Config) -> bool {
        if has_custom_pp_script(&job.script)
            || !cfg.postproc_success_scripts.is_empty()
            || !cfg.postproc_failure_scripts.is_empty()
        {
            return false;
        }
        if job.pp_level == PostProcessLevel::Download {
            return !self
                .pending_postproc
                .lock()
                .get(&job.nzo_id)
                .is_some_and(|d| d.fast_lane_disqualified);
        }
        let covered_sources: Vec<PathBuf> = {
            let pending = self.pending_postproc.lock();
            let Some(data) = pending.get(&job.nzo_id) else {
                return false;
            };
            if !data.is_fast_lane_eligible(cfg) {
                return false;
            }
            let Some(ref report) = data.direct_unpack_report else {
                return false;
            };
            let mut srcs = report.source_volumes.clone();
            if let Some(ref multiset) = report.direct_unpack_multiset {
                for set in &multiset.completed_sets {
                    srcs.extend(set.source_volumes.iter().cloned());
                }
            }
            srcs
        };

        let mut covered_set: HashSet<PathBuf> = HashSet::with_capacity(covered_sources.len() * 2);
        for src in covered_sources {
            crate::postproc::insert_normalized_path(&mut covered_set, src);
        }
        let covered_index = crate::postproc::PathMatchIndex::from_set(&covered_set);

        let Ok(job_files) = self.store.get_job_files(&job.nzo_id) else {
            return false;
        };
        for f in &job_files {
            if f.deleted || f.is_par2 || f.is_par2_recovery {
                continue;
            }
            let path = job.work_dir.join(&f.filename);
            if covered_index.contains(&path) {
                continue;
            }
            if crate::postproc::is_archive_or_volume_path(&path) {
                return false;
            }
        }

        if job.work_dir.is_dir() {
            let Ok(work_files) = crate::postproc::list_non_meta_files(&job.work_dir) else {
                return false;
            };
            for path in work_files {
                if covered_index.contains(&path) || is_nested_par2_path(&path) {
                    continue;
                }
                if crate::postproc::is_archive_or_volume_path(&path) {
                    return false;
                }
            }
        }

        true
    }

    fn is_postproc_candidate_runnable(
        &self,
        job: &JobRecord,
        fast_lane_only: bool,
        cfg: &Config,
        active_dl: &HashSet<String>,
        active_pp: &HashSet<String>,
        pp_provider_paused: Option<&HashSet<String>>,
    ) -> bool {
        job.status == JobStatus::Verifying
            && !job.paused
            && !self.paused_jobs.contains(&job.nzo_id)
            && !self.is_job_cancelled(&job.nzo_id)
            && !active_dl.contains(&job.nzo_id)
            && !active_pp.contains(&job.nzo_id)
            && !self.is_job_provider_deferred(&job.nzo_id)
            && !pp_provider_paused.is_some_and(|s| s.contains(&job.nzo_id))
            && (!fast_lane_only || self.is_job_fast_lane_eligible(job, cfg))
    }

    fn select_next_postproc_job_unlocked(
        &self,
        fast_lane_only: bool,
        cfg: &Config,
    ) -> Result<Option<JobRecord>> {
        if self.pp_paused.load(Ordering::SeqCst) || self.is_shutdown_requested() {
            return Ok(None);
        }
        let jobs = self.store.list_active_jobs()?;
        if jobs.is_empty() {
            return Ok(None);
        }
        let active_dl = self.active_download_ids.lock().clone();
        let active_pp = self.active_postproc_ids.lock().clone();
        let strategy = cfg.effective_postproc_strategy();
        if active_pp.len() >= strategy.job_limit()
            || (fast_lane_only && strategy == PostprocStrategy::Serial)
        {
            return Ok(None);
        }
        let pp_provider_paused = self
            .is_provider_fetch_paused()
            .then(|| self.pp_provider_paused_jobs.lock().clone());

        for job in jobs {
            if self.is_postproc_candidate_runnable(
                &job,
                fast_lane_only,
                cfg,
                &active_dl,
                &active_pp,
                pp_provider_paused.as_ref(),
            ) {
                return Ok(Some(job));
            }
        }
        Ok(None)
    }

    /// Pick the next job awaiting post-processing (`JobStatus::Verifying`) when PP is not paused.
    /// When `fast_lane_only` is `true`, only selects jobs that satisfy strict fast-lane criteria.
    pub(super) fn select_next_postproc_job(
        &self,
        fast_lane_only: bool,
    ) -> Result<Option<JobRecord>> {
        let cfg = self.config_snapshot();
        self.select_next_postproc_job_unlocked(fast_lane_only, &cfg)
    }

    /// Atomically select, re-validate from fresh store state, and claim the next eligible
    /// post-processing job into `active_postproc_ids` while registering its unique claim token
    /// and [`PostProcCancel`] handle under `postproc_claim_lock`.
    pub(in crate::engine) fn claim_next_postproc_job(
        &self,
        fast_lane_only: bool,
    ) -> Result<Option<(JobRecord, u64, PostProcCancel)>> {
        const MAX_CLAIM_RETRIES: usize = 64;
        let _restore_read = self.restore_gate.read();
        let _claim_guard = self.postproc_claim_lock.lock();
        for _ in 0..MAX_CLAIM_RETRIES {
            let cfg = self.config_snapshot();
            let Some(candidate) = self.select_next_postproc_job_unlocked(fast_lane_only, &cfg)?
            else {
                return Ok(None);
            };
            #[cfg(test)]
            if let Some(hook) = self.postproc_claim_after_select_hook.lock().clone() {
                hook(&candidate.nzo_id);
            }
            if self.pp_paused.load(Ordering::SeqCst) || self.is_shutdown_requested() {
                return Ok(None);
            }
            let Some(fresh) = self.store.get_job(&candidate.nzo_id)? else {
                continue;
            };
            let fresh_cfg = self.config_snapshot();
            let provider_paused = self.is_provider_fetch_paused();
            let pp_provider_paused = self.pp_provider_paused_jobs.lock().clone();
            if fresh.status != JobStatus::Verifying
                || fresh.paused
                || self.paused_jobs.contains(&fresh.nzo_id)
                || self.is_job_cancelled(&fresh.nzo_id)
                || self.is_job_provider_deferred(&fresh.nzo_id)
                || (provider_paused && pp_provider_paused.contains(&fresh.nzo_id))
                || (fast_lane_only && !self.is_job_fast_lane_eligible(&fresh, &fresh_cfg))
            {
                continue;
            }

            let pp_cancel = PostProcCancel::default();
            let claimed_token = {
                // Lock order matches `admin::retry::apply_retry_in_place`:
                // `active_download_ids` -> `active_postproc_ids` -> `postproc_cancel`.
                let active_dl = self.active_download_ids.lock();
                if active_dl.contains(&fresh.nzo_id) {
                    None
                } else {
                    let mut active_pp = self.active_postproc_ids.lock();
                    let strategy = fresh_cfg.effective_postproc_strategy();
                    if active_pp.len() >= strategy.job_limit()
                        || (fast_lane_only && strategy == PostprocStrategy::Serial)
                    {
                        return Ok(None);
                    }
                    if active_pp.insert(fresh.nzo_id.clone()) {
                        let token = self
                            .next_postproc_claim_token
                            .fetch_add(1, Ordering::Relaxed);
                        // The cancel handle is registered with the claim, before the History row
                        // shows the job as running, so a `cancel_pp` that sees it running always
                        // reaches it.
                        self.postproc_cancel
                            .lock()
                            .insert(fresh.nzo_id.clone(), (token, pp_cancel.clone()));
                        Some(token)
                    } else {
                        None
                    }
                }
            };
            if let Some(claim_token) = claimed_token {
                return Ok(Some((fresh, claim_token, pp_cancel)));
            }
        }
        Ok(None)
    }

    /// Execute the post-processing phase (verify -> repair -> unpack -> script -> publish)
    /// for the next job waiting in `JobStatus::Verifying`.
    /// Runs independently and concurrently with `download_next_job()`.
    pub async fn postproc_next_job(&self) -> Result<bool> {
        let Some((job, claim_token, pp_cancel)) = self.claim_next_postproc_job(false)? else {
            self.check_idle_and_end_of_queue().await?;
            return Ok(false);
        };
        self.run_claimed_postproc_job(job, claim_token, pp_cancel, false)
            .await
    }

    /// Execute the post-processing phase for the next fast-lane-eligible job waiting in
    /// `JobStatus::Verifying` without waiting behind a heavy repair/unpack job on the standard lane.
    pub async fn postproc_next_fast_job(&self) -> Result<bool> {
        let Some((job, claim_token, pp_cancel)) = self.claim_next_postproc_job(true)? else {
            self.check_idle_and_end_of_queue().await?;
            return Ok(false);
        };
        self.run_claimed_postproc_job(job, claim_token, pp_cancel, true)
            .await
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
                QueueWorkerKind::Download(slot) => {
                    let enabled = slot < self.config.lock().download_job_limit();
                    if enabled {
                        self.download_next_job().await
                    } else {
                        Ok(false)
                    }
                }
                QueueWorkerKind::PostProc => self.postproc_next_job().await,
                QueueWorkerKind::ParallelPostProc => {
                    let strategy = self.config.lock().effective_postproc_strategy();
                    if strategy == PostprocStrategy::Parallel {
                        self.postproc_next_job().await
                    } else {
                        Ok(false)
                    }
                }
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
