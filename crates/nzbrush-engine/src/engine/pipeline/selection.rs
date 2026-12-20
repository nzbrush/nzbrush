use super::super::*;
use nzbrush_nntp::pool::StatCheckResult;
use nzbrush_nntp::RequiredServerFailure;

/// Clock-skew tolerance for file post timestamps when evaluating propagation delay.
/// Bogus future timestamps beyond this threshold are ignored so they cannot stall a job forever.
const FUTURE_CLOCK_SKEW_TOLERANCE_SECS: i64 = 15 * 60;

#[derive(Debug, Clone)]
pub(in crate::engine) enum PreCheckOutcome {
    Passed,
    FailedEarly,
    RequiredServerFailed(RequiredServerFailure),
    RequiredDeferred(TemporaryProviderUnavailable),
    AbortedRemoved,
    Interrupted,
}

fn widespread_missing(checked: usize, missing: usize) -> bool {
    checked >= 10 && missing.saturating_mul(5) >= checked.saturating_mul(4)
}

#[derive(Default)]
struct Availability {
    required: u128,
    found: u128,
    missing_data: usize,
}

impl Availability {
    fn count(&mut self, recovery: bool, bytes: u64, found: bool) {
        let weight = u128::from(bytes.max(1));
        if !recovery {
            self.required += weight;
            self.missing_data += usize::from(!found);
        }
        if found {
            self.found += weight;
        }
    }

    fn below(&self, percent: f64) -> bool {
        // An intact release never needs spare repair capacity.
        self.missing_data != 0
            && self.required != 0
            && (self.found as f64) * 100.0 < percent * self.required as f64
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

    pub(in crate::engine) fn effective_propagation_post_date(
        &self,
        job: &JobRecord,
        now: i64,
    ) -> Option<i64> {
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

    /// Pick the next downloadable job respecting global pause, category pause, item pause,
    /// `Force` priority bypass, propagation delay, `top_only`, and jobs already in PP/active download.
    pub(in crate::engine) fn select_next_downloadable_job(&self) -> Result<Option<JobRecord>> {
        if self.download_floor_paused.load(Ordering::Acquire)
            || self.is_quota_paused()
            || self.is_shutdown_requested()
        {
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
        let global_paused = self.is_global_paused() || self.postproc_holds_downloads();
        let paused_cats = self.paused_categories.lock().clone();
        let active_dl = self.active_download_ids.lock().clone();
        let active_pp = self.active_postproc_ids.lock().clone();
        let now = Timestamp::now().as_second();

        let mut standby = self.store.standby_candidates()?;
        for id in &active_dl {
            standby.extend(self.store.ranked_siblings(id)?);
        }
        let mut seen_non_pp = 0usize;
        for job in jobs {
            if standby.contains(&job.nzo_id) || self.rpc_draining.contains(&job.nzo_id) {
                continue;
            }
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

    pub(in crate::engine) async fn run_pre_check(
        &self,
        job: &mut JobRecord,
        cfg: &Config,
    ) -> Result<PreCheckOutcome> {
        let is_removed = || {
            self.is_job_cancelled(&job.nzo_id)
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
        let mut availability = Availability::default();
        let data = files
            .iter()
            .filter(|f| !f.deleted && !f.is_par2 && !f.is_par2_recovery);
        let recovery = files.iter().filter(|f| !f.deleted && f.is_par2_recovery);
        let strict = cfg.pre_check && cfg.req_completion_rate > 0.0;
        let fast = cfg.fast_fail && cfg.fail_hopeless_jobs;
        let first_pass = (cfg.pre_check && !strict) || (fast && data.clone().count() >= 10);
        let parallel = cfg
            .servers
            .iter()
            .filter(|s| s.enabled)
            .fold(0usize, |sum, s| sum.saturating_add(s.connections))
            .min(cfg.max_inflight_articles)
            .clamp(1, 32);
        let sample = data.clone().filter(|_| first_pass).map(|f| (f, true));
        let full = data.chain(recovery).filter(|_| strict).map(|f| (f, false));
        let mut sampled = 0;
        let mut absent = 0;
        for (f, first_only) in sample.chain(full) {
            if fast && !first_only && widespread_missing(sampled, absent) {
                break;
            }
            if f.is_par2_recovery && !availability.below(cfg.req_completion_rate) {
                break;
            }
            if is_removed() {
                return Ok(PreCheckOutcome::AbortedRemoved);
            }
            if self.is_shutdown_requested() || self.should_pause_download(job) {
                return Ok(PreCheckOutcome::Interrupted);
            }
            let segs = self.store.get_file_segments(&job.nzo_id, f.file_index)?;
            let group = f.groups.first().map(|s| s.as_str());
            let skip = usize::from(first_pass && !first_only && !f.is_par2_recovery);
            let take = if first_only {
                segs.len().min(1)
            } else {
                segs.len()
            };
            let segments = &segs[skip.min(segs.len())..take];
            // Bound parallel STAT calls by both configured connection and article
            // limits. Let each batch return its connections before any early exit.
            for chunk in segments.chunks(parallel) {
                if f.is_par2_recovery && !availability.below(cfg.req_completion_rate) {
                    break;
                }
                let requests = chunk.iter().map(|segment| async move {
                    let bid = format!(
                        "<{}>",
                        segment.message_id.trim_matches(|c| c == '<' || c == '>')
                    );
                    self.pool
                        .stat_article_checked(&bid, group, f.article_date())
                        .await
                });
                let results = {
                    let shutdown = self.shutdown_notify.notified();
                    tokio::pin!(shutdown);
                    shutdown.as_mut().enable();
                    if self.is_shutdown_requested() {
                        return Ok(PreCheckOutcome::Interrupted);
                    }
                    tokio::select! {
                        results = futures::future::join_all(requests) => results,
                        _ = shutdown => return Ok(PreCheckOutcome::Interrupted),
                    }
                };
                if is_removed() {
                    return Ok(PreCheckOutcome::AbortedRemoved);
                }
                if self.is_shutdown_requested() || self.should_pause_download(job) {
                    return Ok(PreCheckOutcome::Interrupted);
                }
                for (segment, stat_res) in chunk.iter().zip(results) {
                    sampled += usize::from(first_only);
                    checked += 1;
                    match stat_res {
                        StatCheckResult::Found => {
                            availability.count(f.is_par2_recovery, segment.declared_bytes, true)
                        }
                        StatCheckResult::NotFound => {
                            availability.count(f.is_par2_recovery, segment.declared_bytes, false);
                            missing += 1;
                            absent += usize::from(first_only);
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
        }
        if is_removed() {
            return Ok(PreCheckOutcome::AbortedRemoved);
        }
        if self.is_shutdown_requested() || self.should_pause_download(job) {
            return Ok(PreCheckOutcome::Interrupted);
        }
        job.pre_check_done = true;
        let has_par2 = files.iter().any(|f| !f.deleted && f.is_par2);
        let missing_pct = if checked == 0 {
            0.0
        } else {
            (missing as f64) * 100.0 / (checked as f64)
        };
        let insufficient = (fast && widespread_missing(sampled, absent))
            || (strict && availability.below(cfg.req_completion_rate))
            || (cfg.pre_check && !strict && !has_par2 && checked > 0 && checked == missing);
        let fail_early = cfg.fail_hopeless_jobs && insufficient;
        let decision = if fail_early {
            "fail"
        } else if insufficient {
            let msg = format!("Pre-check advisory: availability below threshold ({missing}/{checked} missing); continuing because automatic abort is disabled");
            job.warnings.push(msg.clone());
            let _ = self
                .store
                .record_warning("WARNING", &format!("{}: {msg}", job.nzo_id));
            "advisory"
        } else {
            "pass"
        };
        self.store.update_job_progress(job)?;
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
        if fail_early {
            Ok(PreCheckOutcome::FailedEarly)
        } else {
            Ok(PreCheckOutcome::Passed)
        }
    }

    pub(in crate::engine) fn claim_next_downloadable_job(
        &self,
    ) -> Result<Option<(JobRecord, ActiveJobGuard<'_>)>> {
        let _restore_read = self.restore_gate.read();
        let _claim = self.download_claim_lock.lock();
        let limit = self.config.lock().download_job_limit();
        if self.active_download_ids.lock().len() >= limit {
            return Ok(None);
        }
        let Some(job) = self.select_next_downloadable_job()? else {
            return Ok(None);
        };
        {
            let mut active = self.active_download_ids.lock();
            if !self
                .store
                .get_job(&job.nzo_id)?
                .is_some_and(|j| j.status == JobStatus::Queued && !j.paused)
                || self.rpc_draining.contains(&job.nzo_id)
                || self.store.candidate_in_use(&job.nzo_id, &active)?
                || !active.insert(job.nzo_id.clone())
            {
                return Ok(None);
            }
        }
        let guard = ActiveJobGuard {
            set: &self.active_download_ids,
            nzo_id: job.nzo_id.clone(),
        };
        Ok(Some((job, guard)))
    }
}

#[cfg(test)]
mod availability_tests {
    #[tokio::test]
    async fn download_floor_after_admission_needs_only_queue_resume() {
        use super::{Config, JobStatus, NzbEngine};
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = Config::with_base_dir(tmp.path().join("data"));
        cfg.pre_check = false;
        cfg.fast_fail = false;
        let engine = NzbEngine::new(cfg).unwrap();
        let xml = br#"<nzb><file poster="user" date="1700000000" subject="sample.bin yEnc (1/1)"><groups><group>alt.test</group></groups><segments><segment bytes="128" number="1">a@test</segment></segments></file></nzb>"#;
        engine
            .add_nzb_bytes("sample.nzb", xml, Default::default())
            .await
            .unwrap();
        let (job, guard) = engine.claim_next_downloadable_job().unwrap().unwrap();
        let id = job.nzo_id.clone();
        // Simulate a volume crossing the threshold after the admission check.
        engine.update_config(|cfg| cfg.min_free_space_bytes = u64::MAX);
        assert!(Box::pin(engine.download_selected_job(job, guard))
            .await
            .unwrap());
        let saved = engine.get_job(&id).unwrap().unwrap();
        assert_eq!(saved.status, JobStatus::Queued);
        assert!(!saved.paused);
        assert!(engine.is_global_paused());
        assert!(!engine.download_next_job().await.unwrap());
        engine.update_config(|cfg| cfg.min_free_space_bytes = 0);
        engine.resume_global().await;
        assert_eq!(
            engine
                .select_next_downloadable_job()
                .unwrap()
                .unwrap()
                .nzo_id,
            id
        );
    }

    use super::Availability;
    #[test]
    fn fast_failure_requires_ten_files_and_eighty_percent_confirmed_misses() {
        assert!(!super::widespread_missing(9, 9));
        assert!(!super::widespread_missing(10, 7));
        assert!(super::widespread_missing(10, 8));
        assert!(!super::widespread_missing(11, 8));
        assert!(super::widespread_missing(11, 9));
    }
    #[test]
    fn completion_threshold_counts_available_repair_bytes_but_never_requires_spares_for_intact_files(
    ) {
        let mut a = Availability::default();
        a.count(false, 900, true);
        assert!(!a.below(100.2));
        a.count(false, 100, false);
        assert!(!a.below(90.));
        assert!(a.below(90.1));
        a.count(true, 500, false);
        assert!(a.below(100.2));
        a.count(true, 100, true);
        assert!(!a.below(100.));
        assert!(a.below(100.2));
        a.count(true, 2, true);
        assert!(!a.below(100.2));
    }
}

#[cfg(test)]
mod candidate_tests {
    use super::*;
    #[tokio::test]
    async fn all_keeps_variants_and_force_bypasses_exact_duplicates() {
        use nzbrush_core::config::DupeMode;
        let tmp = tempfile::tempdir().unwrap();
        let engine = NzbEngine::new(Config::with_base_dir(tmp.path())).unwrap();
        for (variant, mode, expected) in [
            (1, DupeMode::Score, true),
            (2, DupeMode::All, true),
            (1, DupeMode::Score, false),
            (1, DupeMode::Force, true),
        ] {
            let xml = format!(
                r#"<nzb><file poster="u" date="1700000000" subject="a{variant}.bin yEnc (1/1)"><groups><group>alt.test</group></groups><segments><segment bytes="32" number="1">{variant}@test</segment></segments></file></nzb>"#
            );
            let r = engine
                .add_nzb_bytes(
                    "same.nzb",
                    xml.as_bytes(),
                    crate::engine::AddJobOptions {
                        dupe_key: Some("movie".into()),
                        dupe_mode: mode,
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            assert_eq!(r.accepted, expected);
        }
        assert!(engine.standby_candidates().unwrap().is_empty());
    }

    #[tokio::test]
    async fn retained_backup_released_on_failure_and_bad_mark() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = Config::with_base_dir(tmp.path());
        let engine = NzbEngine::new(cfg.clone()).unwrap();
        let mut ids = Vec::new();
        for score in [10, 30, 20] {
            let xml = format!(
                r#"<nzb><file poster="u" date="1700000000" subject="a{score}.bin yEnc (1/1)"><groups><group>alt.test</group></groups><segments><segment bytes="32" number="1">{score}@test</segment></segments></file></nzb>"#
            );
            let opts = crate::engine::AddJobOptions {
                dupe_key: Some("one".into()),
                dupe_score: score,
                ..Default::default()
            };
            ids.push(
                engine
                    .add_nzb_bytes(&format!("{score}.nzb"), xml.as_bytes(), opts)
                    .await
                    .unwrap()
                    .nzo_ids[0]
                    .clone(),
            );
        }
        for idx in [0, 2] {
            assert!(engine
                .rpc_delete_group(&ids[idx], "groupdupedelete")
                .unwrap());
        }
        for (idx, status) in [(1, JobStatus::Failed), (2, JobStatus::Completed)] {
            let (mut j, guard) = engine.claim_next_downloadable_job().unwrap().unwrap();
            assert_eq!(j.nzo_id, ids[idx]);
            j.status = status;
            engine.store.update_job(&j).unwrap();
            engine.record_history_entry(&j, 1, 0).unwrap();
            drop(guard);
        }
        assert!(engine.select_next_downloadable_job().unwrap().is_none());
        assert!(engine.reject_candidate(&ids[2]).unwrap());
        assert_eq!(
            engine
                .select_next_downloadable_job()
                .unwrap()
                .unwrap()
                .nzo_id,
            ids[0]
        );
    }

    #[tokio::test]
    async fn candidate_choice_survives_restart_and_releases_on_failure_or_rejection() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = Config::with_base_dir(tmp.path());
        let engine = NzbEngine::new(cfg.clone()).unwrap();
        let mut ids = Vec::new();
        for score in [10, 30, 20] {
            let xml = format!(
                r#"<nzb><file poster="u" date="1700000000" subject="a{score}.bin yEnc (1/1)"><groups><group>alt.test</group></groups><segments><segment bytes="32" number="1">{score}@test</segment></segments></file></nzb>"#
            );
            let opts = crate::engine::AddJobOptions {
                dupe_key: Some("one".into()),
                dupe_score: score,
                ..Default::default()
            };
            ids.push(
                engine
                    .add_nzb_bytes(&format!("{score}.nzb"), xml.as_bytes(), opts)
                    .await
                    .unwrap()
                    .nzo_ids[0]
                    .clone(),
            );
        }
        let duplicate = engine
            .add_nzb_bytes(
                "copy.nzb",
                engine
                    .store
                    .get_job_nzb_xml(&ids[0])
                    .unwrap()
                    .unwrap()
                    .as_bytes(),
                crate::engine::AddJobOptions {
                    dupe_key: Some("different".into()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert!(!duplicate.accepted);
        drop(engine);
        let e = NzbEngine::new(cfg).unwrap();
        for (index, status) in [(1, JobStatus::Failed), (2, JobStatus::Completed)] {
            let (mut j, guard) = e.claim_next_downloadable_job().unwrap().unwrap();
            assert_eq!(j.nzo_id, ids[index]);
            assert!(e.claim_next_downloadable_job().unwrap().is_none());
            j.status = status;
            e.store.update_job(&j).unwrap();
            e.record_history_entry(&j, 1, 0).unwrap();
            drop(guard);
        }
        assert!(e.claim_next_downloadable_job().unwrap().is_none());
        for score in [19, 20, 99] {
            let xml = br#"<nzb><file poster="u" date="1700000000" subject="late.bin yEnc (1/1)"><groups><group>alt.test</group></groups><segments><segment bytes="32" number="1">late@test</segment></segments></file></nzb>"#;
            let opts = AddJobOptions {
                dupe_key: Some("one".into()),
                dupe_score: score,
                ..Default::default()
            };
            let late = e.add_nzb_bytes("late.nzb", xml, opts).await.unwrap();
            assert_eq!(late.accepted, score > 20);
            if late.accepted {
                let (mut upgrade, guard) = e.claim_next_downloadable_job().unwrap().unwrap();
                assert_eq!(upgrade.nzo_id, late.nzo_ids[0]);
                upgrade.status = JobStatus::Failed;
                e.store.update_job(&upgrade).unwrap();
                e.record_history_entry(&upgrade, 1, 0).unwrap();
                drop(guard);
                assert!(e.select_next_downloadable_job().unwrap().is_none());
                assert_eq!(
                    e.store.get_job(&ids[2]).unwrap().unwrap().status,
                    JobStatus::Completed
                );
            }
        }
        assert!(e.rpc_dupe_edit(&ids[2], "historymarkgood", ""));
        assert!(e.rpc_dupe_edit(&ids[0], "groupsetdupemode", "ALL"));
        assert!(e.select_next_downloadable_job().unwrap().is_none());
        assert!(e.rpc_dupe_edit(&ids[0], "groupsetdupemode", "FORCE"));
        assert_eq!(
            e.select_next_downloadable_job().unwrap().unwrap().nzo_id,
            ids[0]
        );
        assert!(!e.rpc_dupe_edit(&ids[0], "groupsetdupemode", "bogus"));
        assert!(e.rpc_dupe_edit(&ids[0], "groupsetdupemode", "SCORE"));
        assert!(e.reject_candidate(&ids[2]).unwrap());
        assert!(!e.reject_candidate(&ids[2]).unwrap());
        assert_eq!(
            e.select_next_downloadable_job().unwrap().unwrap().nzo_id,
            ids[0]
        );
    }
}
