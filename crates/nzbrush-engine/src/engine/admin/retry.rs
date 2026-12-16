use super::super::ingest::{redact_braced_passwords, sanitize_log_filename};
use super::super::*;

/// Releases `NzbEngine::retry_gate` however an async retry ends, including a dropped request.
struct RetryGateGuard<'a> {
    gate: &'a Mutex<HashSet<String>>,
    nzo_id: &'a str,
}

impl Drop for RetryGateGuard<'_> {
    fn drop(&mut self) {
        self.gate.lock().remove(self.nzo_id);
    }
}

/// Keeps a retried job's ID in `NzbEngine::active_download_ids` until SQLite mutations,
/// stale-file cleanup, and option updates have all finished (or the retry aborts early).
struct RetryDownloadClaimGuard<'a> {
    active_downloads: &'a Mutex<HashSet<String>>,
    nzo_id: String,
}

impl Drop for RetryDownloadClaimGuard<'_> {
    fn drop(&mut self) {
        self.active_downloads.lock().remove(&self.nzo_id);
    }
}

#[cfg(test)]
type RetryPreCleanupHookMap = Mutex<HashMap<String, Box<dyn FnOnce() + Send>>>;

#[cfg(test)]
fn retry_pre_cleanup_hooks() -> &'static RetryPreCleanupHookMap {
    static HOOKS: std::sync::OnceLock<RetryPreCleanupHookMap> = std::sync::OnceLock::new();
    HOOKS.get_or_init(|| Mutex::new(HashMap::new()))
}

#[cfg(test)]
fn run_retry_pre_cleanup_hook(nzo_id: &str) {
    if let Some(hook) = retry_pre_cleanup_hooks().lock().remove(nzo_id) {
        hook();
    }
}

enum RetryDispatch<'a> {
    Handled(RetryOutcome),
    NeedsInPlace(RetryGateGuard<'a>),
}

/// Safely checks whether `work_dir` exists as a real directory (not a symlink, no `..`
/// traversal) and contains at least one non-hidden, non-metadata, non-symlink regular
/// payload file with non-zero length.
fn work_dir_has_repostprocess_payload(work_dir: &Path) -> bool {
    use std::path::Component;

    if work_dir.as_os_str().is_empty()
        || work_dir
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return false;
    }
    let Ok(root_meta) = std::fs::symlink_metadata(work_dir) else {
        return false;
    };
    if !root_meta.is_dir() || root_meta.file_type().is_symlink() {
        return false;
    }

    const MAX_DIRS: usize = 64;
    const MAX_ENTRIES: usize = 4096;
    let mut dirs_visited = 0usize;
    let mut entries_visited = 0usize;
    let mut stack = vec![work_dir.to_path_buf()];

    while let Some(cur) = stack.pop() {
        dirs_visited += 1;
        if dirs_visited > MAX_DIRS {
            break;
        }
        let Ok(rd) = std::fs::read_dir(&cur) else {
            continue;
        };
        for entry in rd.flatten() {
            entries_visited += 1;
            if entries_visited > MAX_ENTRIES {
                return false;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let fname = entry.file_name();
            let name = fname.to_string_lossy();
            if name.starts_with('.')
                || name.starts_with("__nzbrush_")
                || name.starts_with("._nzbrush_")
                || name.starts_with("_UNPACK_")
                || name.starts_with("_PUBLISH_")
            {
                continue;
            }
            if ft.is_dir() {
                if dirs_visited + stack.len() < MAX_DIRS {
                    stack.push(entry.path());
                }
                continue;
            }
            if ft.is_file() {
                if let Ok(meta) = entry.metadata() {
                    if meta.len() > 0 {
                        return true;
                    }
                }
            }
        }
    }
    false
}

impl NzbEngine {
    #[cfg(test)]
    pub(crate) fn set_retry_pre_cleanup_hook(nzo_id: &str, hook: impl FnOnce() + Send + 'static) {
        retry_pre_cleanup_hooks()
            .lock()
            .insert(nzo_id.to_string(), Box::new(hook));
    }
    /// Retry a failed/incomplete job from history: re-fetches ONLY missing segments,
    /// optionally merging a supplemental NZB or updating password.
    /// Retry a failed attempt. A failed job keeps its working directory and verified segments
    /// but continues under a new public ID; a failed URL fetch replays the saved request as a
    /// new attempt. A job still in the queue (e.g. paused for a password) resumes in place
    /// under its own ID. The old History row is removed only once the new attempt exists.
    pub fn retry_job(
        self: &Arc<Self>,
        nzo_id: &str,
        supplemental_nzb: Option<&[u8]>,
        new_password: Option<String>,
    ) -> Result<RetryOutcome> {
        self.retry_job_with_filename(
            nzo_id,
            supplemental_nzb.map(|raw| ("supplemental.nzb", raw)),
            new_password,
        )
    }

    fn try_acquire_retry_gate<'a>(&'a self, nzo_id: &'a str) -> Option<RetryGateGuard<'a>> {
        let mut gate = self.retry_gate.lock();
        if !gate.insert(nzo_id.to_string()) {
            return None;
        }
        Some(RetryGateGuard {
            gate: &self.retry_gate,
            nzo_id,
        })
    }

    fn prepare_retry_dispatch<'a>(
        self: &'a Arc<Self>,
        nzo_id: &'a str,
        supplemental_nzb: Option<(&str, &[u8])>,
        new_password: &mut Option<String>,
    ) -> Result<RetryDispatch<'a>> {
        let Some(gate) = self.try_acquire_retry_gate(nzo_id) else {
            let reason = "A retry of this job is already starting";
            tracing::warn!(
                component = "admin",
                nzo_id = %nzo_id,
                reason,
                "Retry refused"
            );
            return Ok(RetryDispatch::Handled(RetryOutcome::Refused(reason.into())));
        };
        if let Some(job) = self.store.get_job(nzo_id)? {
            return match job.status {
                JobStatus::Failed => Ok(RetryDispatch::Handled(self.retry_failed_job(
                    &job,
                    supplemental_nzb,
                    new_password.take(),
                )?)),
                JobStatus::Queued | JobStatus::Paused => Ok(RetryDispatch::NeedsInPlace(gate)),
                _ => {
                    let reason = format!("Job is {}, not a failed attempt", job.status.as_str());
                    tracing::warn!(
                        component = "admin",
                        nzo_id = %nzo_id,
                        status = %job.status.as_str(),
                        reason = %reason,
                        "Retry refused"
                    );
                    Ok(RetryDispatch::Handled(RetryOutcome::Refused(reason)))
                }
            };
        }
        Ok(RetryDispatch::Handled(
            self.retry_missing_job_fallback(nzo_id, new_password.take())?,
        ))
    }

    pub fn retry_job_with_filename(
        self: &Arc<Self>,
        nzo_id: &str,
        supplemental_nzb: Option<(&str, &[u8])>,
        mut new_password: Option<String>,
    ) -> Result<RetryOutcome> {
        match self.prepare_retry_dispatch(nzo_id, supplemental_nzb, &mut new_password)? {
            RetryDispatch::Handled(out) => Ok(out),
            RetryDispatch::NeedsInPlace(_gate) => {
                self.retry_in_place(nzo_id, supplemental_nzb, new_password)
            }
        }
    }

    /// Non-blocking async variant of [`Self::retry_job`] for Tokio handlers: offloads on-disk
    /// post-processing checkpoint / PAR2 verification to `spawn_blocking` when resuming a paused
    /// job in place.
    pub async fn retry_job_async(
        self: &Arc<Self>,
        nzo_id: &str,
        supplemental_nzb: Option<&[u8]>,
        new_password: Option<String>,
    ) -> Result<RetryOutcome> {
        self.retry_job_with_filename_async(
            nzo_id,
            supplemental_nzb.map(|raw| ("supplemental.nzb", raw)),
            new_password,
        )
        .await
    }

    /// Non-blocking async retry variant accepting `(filename, bytes)` for an uploaded supplemental
    /// NZB or container (`.nzb.gz`, `.zip`, `.bz2`, `.7z`, `.rar`), preserving `{{password}}` in
    /// the uploaded filename.
    pub async fn retry_job_with_filename_async(
        self: &Arc<Self>,
        nzo_id: &str,
        supplemental_nzb: Option<(&str, &[u8])>,
        mut new_password: Option<String>,
    ) -> Result<RetryOutcome> {
        match self.prepare_retry_dispatch(nzo_id, supplemental_nzb, &mut new_password)? {
            RetryDispatch::Handled(out) => Ok(out),
            RetryDispatch::NeedsInPlace(_gate) => {
                self.retry_in_place_async(nzo_id, supplemental_nzb, new_password)
                    .await
            }
        }
    }

    fn retry_missing_job_fallback(
        self: &Arc<Self>,
        nzo_id: &str,
        new_password: Option<String>,
    ) -> Result<RetryOutcome> {
        if let Some(source) = self.store.retry_source(nzo_id)? {
            let has_new_password = new_password.is_some();
            match self.enqueue_retry_source(&source.raw_url, &source.opts_json, new_password)? {
                Ok((new_id, safe_url)) => {
                    let _ = self.store.delete_history_item(nzo_id);
                    tracing::info!(
                        component = "admin",
                        nzo_id = %nzo_id,
                        mode = "url_replay",
                        new_nzo_id = %new_id,
                        url = %redact_braced_passwords(&safe_url),
                        has_supplemental_nzb = false,
                        has_new_password,
                        "Retry accepted"
                    );
                    return Ok(RetryOutcome::Started(new_id));
                }
                Err(reason) => {
                    tracing::warn!(
                        component = "admin",
                        nzo_id = %nzo_id,
                        mode = "url_replay",
                        reason = %reason,
                        "Retry refused"
                    );
                    return Ok(RetryOutcome::Refused(reason));
                }
            }
        }
        let reason = match self.store.get_history_item(nzo_id)? {
            None => "No such failed job",
            Some(h) if h.status != "Failed" => "Only failed jobs can be retried",
            Some(_) => "Nothing left to retry from: the job data and source request are gone",
        };
        tracing::warn!(
            component = "admin",
            nzo_id = %nzo_id,
            reason,
            "Retry refused"
        );
        Ok(RetryOutcome::Refused(reason.to_string()))
    }

    fn parse_supplemental_nzb(
        &self,
        nzo_id: &str,
        filename: &str,
        raw: &[u8],
    ) -> Result<(nzbrush_core::nzb::NzbDocument, Option<String>)> {
        let allow_inc = self.config.lock().allow_incomplete_nzb;
        let entries = extract_nzbs_from_container(filename, raw).inspect_err(|e| {
            tracing::warn!(
                component = "admin",
                nzo_id = %nzo_id,
                filename = %sanitize_log_filename(filename),
                error = %e,
                "Retry failed: invalid supplemental NZB container"
            );
        })?;
        if entries.is_empty() {
            return Err(NzbError::Parse(
                "Supplemental NZB container contained no NZB files".into(),
            ));
        }
        let mut fallback_pw = extract_braced_password_after_cat_prefix(filename);
        let mut combined_doc: Option<nzbrush_core::nzb::NzbDocument> = None;
        for entry in entries {
            let parsed = parse_nzb(&entry.bytes, allow_inc).inspect_err(|e| {
                tracing::warn!(
                    component = "admin",
                    nzo_id = %nzo_id,
                    entry = %sanitize_log_filename(&entry.name),
                    error = %e,
                    "Retry failed: invalid supplemental NZB"
                );
            })?;
            if fallback_pw.is_none() {
                fallback_pw = extract_braced_password_after_cat_prefix(&entry.name)
                    .or_else(|| {
                        parsed
                            .document
                            .meta
                            .password
                            .clone()
                            .filter(|s| !s.is_empty())
                    })
                    .or_else(|| {
                        parsed
                            .document
                            .meta
                            .title
                            .as_deref()
                            .and_then(extract_braced_password_after_cat_prefix)
                    });
            }
            match &mut combined_doc {
                None => combined_doc = Some(parsed.document),
                Some(doc) => {
                    if doc.meta.password.is_none() {
                        doc.meta.password = parsed.document.meta.password;
                    }
                    if doc.meta.title.is_none() {
                        doc.meta.title = parsed.document.meta.title;
                    }
                    doc.files.extend(parsed.document.files);
                }
            }
        }
        Ok((combined_doc.unwrap(), fallback_pw))
    }

    fn should_invalidate_unverified_checkpoint_for_retry(&self, nzo_id: &str) -> Result<bool> {
        let Some(cp) = self.store.get_postproc_checkpoint(nzo_id)? else {
            return Ok(false);
        };
        if cp.verified_ok {
            return Ok(false);
        }
        for f in self.store.get_job_files(nzo_id)? {
            if f.deleted {
                continue;
            }
            if self
                .store
                .get_file_segments(nzo_id, f.file_index)?
                .iter()
                .any(|s| s.state != SegmentState::Verified)
            {
                let _ = self.store.clear_postproc_checkpoint(nzo_id);
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn cleanup_replaced_retry_files(
        &self,
        work_dir: &Path,
        nzo_id: &str,
        replaced_filenames: &[String],
    ) {
        if replaced_filenames.is_empty() {
            return;
        }
        #[cfg(test)]
        run_retry_pre_cleanup_hook(nzo_id);
        for fname in replaced_filenames {
            let path = work_dir.join(fname);
            match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    tracing::warn!(
                        component = "admin",
                        nzo_id = %nzo_id,
                        filename = %sanitize_log_filename(fname),
                        error = %e,
                        "Failed to remove replaced partial file during retry"
                    );
                }
            }
        }
        // Clear any cached Direct Unpack session, clean-resume cache, and stale
        // `_UNPACK_<id>` staging so retry never reuses data from replaced files.
        self.clear_clean_resume_cache_for_job(nzo_id);
        let dropped_du = self.paused_direct_unpack_cache.lock().remove(nzo_id);
        drop(dropped_du);
        let staging = work_dir.join(format!("_UNPACK_{nzo_id}"));
        if staging.exists() {
            let _ = std::fs::remove_dir_all(&staging);
        }
    }

    fn sync_retry_nzb_and_indexer_password(&self, work_dir: &Path, nzo_id: &str) -> Result<()> {
        if let Some(nzb_xml) = self.store.get_job_nzb_xml(nzo_id)? {
            if work_dir.is_dir() {
                let _ = std::fs::write(work_dir.join("__nzbrush_job.nzb"), nzb_xml.as_bytes());
            }
        }
        if self.store.get_job_indexer_password(nzo_id)?.is_none() {
            self.indexer_passwords.lock().remove(nzo_id);
        }
        Ok(())
    }

    fn retry_failed_job(
        &self,
        job: &JobRecord,
        supplemental_nzb: Option<(&str, &[u8])>,
        new_password: Option<String>,
    ) -> Result<RetryOutcome> {
        let old_id = job.nzo_id.as_str();
        let has_supplemental_nzb = supplemental_nzb.is_some();
        let has_new_password = new_password.is_some();
        if self.active_download_ids.lock().contains(old_id)
            || self.active_postproc_ids.lock().contains(old_id)
        {
            let reason = "The failed attempt is still shutting down";
            tracing::warn!(
                component = "admin",
                nzo_id = %old_id,
                reason,
                "Retry refused"
            );
            return Ok(RetryOutcome::Refused(reason.into()));
        }
        if job.published {
            let reason = "Files were already published; retry with a replacement NZB";
            tracing::warn!(
                component = "admin",
                nzo_id = %old_id,
                reason,
                "Retry refused"
            );
            return Ok(RetryOutcome::Refused(reason.into()));
        }
        // Validate a supplemental NZB (including compressed containers) before anything changes.
        let parsed = match supplemental_nzb {
            Some((sup_fname, raw)) => Some(self.parse_supplemental_nzb(old_id, sup_fname, raw)?),
            None => None,
        };
        self.pending_postproc.lock().remove(old_id);
        self.clear_clean_resume_cache_for_job(old_id);
        let _ = self.store.clear_postproc_checkpoint(old_id);
        let new_id = format!("NZBrush_nzo_{}", uuid::Uuid::new_v4().simple());
        let dl_claim = {
            self.active_download_ids.lock().insert(new_id.clone());
            RetryDownloadClaimGuard {
                active_downloads: &self.active_download_ids,
                nzo_id: new_id.clone(),
            }
        };
        if !self.store.rekey_failed_job_for_retry(old_id, &new_id)? {
            let reason = "No such failed job";
            tracing::warn!(
                component = "admin",
                nzo_id = %old_id,
                reason,
                "Retry refused"
            );
            return Ok(RetryOutcome::Refused(reason.into()));
        }
        // Runtime state keyed by the old attempt.
        self.cancelled_jobs.lock().remove(old_id);
        self.clear_resume_pause_state(old_id);
        self.pp_provider_paused_jobs.lock().remove(old_id);
        {
            let mut pws = self.indexer_passwords.lock();
            if let Some(pw) = pws.remove(old_id) {
                pws.insert(new_id.clone(), pw);
            }
        }
        // Direct Unpack staging is named after the attempt; carry its progress over.
        let old_staging = job.work_dir.join(format!("_UNPACK_{old_id}"));
        if old_staging.is_dir() {
            let _ = std::fs::rename(&old_staging, job.work_dir.join(format!("_UNPACK_{new_id}")));
        }
        match parsed {
            Some((mut doc, fallback_pw)) => {
                if doc.meta.password.as_deref().is_none_or(str::is_empty) {
                    if let Some(ref fb) = fallback_pw {
                        doc.meta.password = Some(fb.clone());
                    }
                }
                let (_added, replaced_filenames) =
                    self.store.merge_retry_nzb_detailed(&new_id, &doc)?;
                self.cleanup_replaced_retry_files(&job.work_dir, &new_id, &replaced_filenames);
                self.sync_retry_nzb_and_indexer_password(&job.work_dir, &new_id)?;
                if let Some(pw) = new_password {
                    self.change_job_options(&new_id, None, None, None, Some(pw))?;
                }
            }
            None => {
                self.store
                    .reset_missing_segments_for_retry(&new_id, new_password)?;
            }
        }
        tracing::info!(
            component = "admin",
            nzo_id = %old_id,
            mode = "failed_rekey",
            new_nzo_id = %new_id,
            has_supplemental_nzb,
            has_new_password,
            retry_count = job.retry_count + 1,
            "Retry accepted"
        );
        self.queue_was_active.store(true, Ordering::SeqCst);
        drop(dl_claim);
        self.notify_queue();
        Ok(RetryOutcome::Started(new_id))
    }

    fn job_needing_postproc_resume_check(
        &self,
        nzo_id: &str,
        has_supplemental_nzb: bool,
    ) -> Result<Option<JobRecord>> {
        if has_supplemental_nzb {
            return Ok(None);
        }
        match self.store.get_job(nzo_id)? {
            Some(job) if job.status == JobStatus::Paused && !job.published => {
                if self.should_invalidate_unverified_checkpoint_for_retry(nzo_id)? {
                    Ok(None)
                } else {
                    Ok(Some(job))
                }
            }
            _ => Ok(None),
        }
    }

    /// Resume a job that never left the queue (e.g. paused for a password) under its own ID.
    fn retry_in_place(
        &self,
        nzo_id: &str,
        supplemental_nzb: Option<(&str, &[u8])>,
        new_password: Option<String>,
    ) -> Result<RetryOutcome> {
        let resume_in_postproc =
            match self.job_needing_postproc_resume_check(nzo_id, supplemental_nzb.is_some())? {
                Some(job) => self.can_resume_in_postproc(&job)?,
                None => false,
            };
        self.apply_retry_in_place(nzo_id, supplemental_nzb, new_password, resume_in_postproc)
    }

    async fn retry_in_place_async(
        &self,
        nzo_id: &str,
        supplemental_nzb: Option<(&str, &[u8])>,
        new_password: Option<String>,
    ) -> Result<RetryOutcome> {
        let resume_in_postproc =
            match self.job_needing_postproc_resume_check(nzo_id, supplemental_nzb.is_some())? {
                Some(job) => self.can_resume_in_postproc_async(&job).await?,
                None => false,
            };
        #[cfg(test)]
        {
            let hook = self.retry_pre_apply_hook.lock().take();
            if let Some(barrier) = hook {
                barrier.wait().await;
            }
        }
        self.apply_retry_in_place(nzo_id, supplemental_nzb, new_password, resume_in_postproc)
    }

    fn apply_retry_in_place(
        &self,
        nzo_id: &str,
        supplemental_nzb: Option<(&str, &[u8])>,
        new_password: Option<String>,
        resume_in_postproc: bool,
    ) -> Result<RetryOutcome> {
        let has_supplemental_nzb = supplemental_nzb.is_some();
        let has_new_password = new_password.is_some();
        let dl_claim = {
            let mut active_dl = self.active_download_ids.lock();
            if active_dl.contains(nzo_id) || self.active_postproc_ids.lock().contains(nzo_id) {
                let reason = "Job is currently active and cannot be retried in place";
                tracing::warn!(
                    component = "admin",
                    nzo_id = %nzo_id,
                    reason,
                    "Retry refused"
                );
                return Ok(RetryOutcome::Refused(reason.into()));
            }
            active_dl.insert(nzo_id.to_string());
            RetryDownloadClaimGuard {
                active_downloads: &self.active_download_ids,
                nzo_id: nzo_id.to_string(),
            }
        };

        if let Some((sup_fname, raw)) = supplemental_nzb {
            let (mut doc, fallback_pw) = self.parse_supplemental_nzb(nzo_id, sup_fname, raw)?;
            if doc.meta.password.as_deref().is_none_or(str::is_empty) {
                if let Some(ref fb) = fallback_pw {
                    doc.meta.password = Some(fb.clone());
                }
            }
            let existing_job = self.store.get_job(nzo_id)?;
            let (_added, replaced_filenames) = match self
                .store
                .merge_retry_nzb_in_place_detailed_tx(nzo_id, &doc, new_password.as_deref())?
            {
                Ok(outcome) => outcome,
                Err(reason) => {
                    tracing::warn!(
                        component = "admin",
                        nzo_id = %nzo_id,
                        reason = %reason,
                        "Retry refused"
                    );
                    return Ok(RetryOutcome::Refused(reason));
                }
            };
            if let Some(work_dir) = existing_job.as_ref().map(|j| j.work_dir.as_path()) {
                self.cleanup_replaced_retry_files(work_dir, nzo_id, &replaced_filenames);
                self.sync_retry_nzb_and_indexer_password(work_dir, nzo_id)?;
            }
        } else {
            match self
                .store
                .retry_in_place_tx(nzo_id, new_password, resume_in_postproc)?
            {
                Ok(()) => {}
                Err(reason) => {
                    tracing::warn!(
                        component = "admin",
                        nzo_id = %nzo_id,
                        reason = %reason,
                        "Retry refused"
                    );
                    return Ok(RetryOutcome::Refused(reason));
                }
            }
        }

        let mode = if resume_in_postproc {
            "in_place_postproc"
        } else {
            "in_place_download"
        };
        tracing::info!(
            component = "admin",
            nzo_id = %nzo_id,
            mode,
            new_nzo_id = %nzo_id,
            has_supplemental_nzb,
            has_new_password,
            "Retry accepted"
        );
        self.clear_resume_pause_state(nzo_id);
        self.pp_provider_paused_jobs.lock().remove(nzo_id);
        self.pending_postproc.lock().remove(nzo_id);
        self.clear_clean_resume_cache_for_job(nzo_id);
        self.queue_was_active.store(true, Ordering::SeqCst);
        drop(dl_claim);
        self.notify_queue();
        Ok(RetryOutcome::Started(nzo_id.to_string()))
    }

    /// Retry a failed History row from a replacement NZB when nothing is left to resume
    /// from (e.g. a URL failure recorded before its request was kept). The NZB becomes the
    /// new attempt with the row's name and category; the old row goes once it is accepted.
    pub async fn retry_with_replacement_nzb(
        self: &Arc<Self>,
        nzo_id: &str,
        filename: &str,
        raw: &[u8],
        password: Option<String>,
    ) -> Result<RetryOutcome> {
        let has_new_password = password.is_some();
        let (hist, old_job, source, _gate) = {
            let mut gate = self.retry_gate.lock();
            let hist = match self.store.get_history_item(nzo_id)? {
                Some(h) if h.status == "Failed" => h,
                _ => {
                    let reason = "No such failed job";
                    tracing::warn!(
                        component = "admin",
                        nzo_id = %nzo_id,
                        mode = "replacement_nzb",
                        reason,
                        "Retry refused"
                    );
                    return Ok(RetryOutcome::Refused(reason.into()));
                }
            };
            if self.active_download_ids.lock().contains(nzo_id)
                || self.active_postproc_ids.lock().contains(nzo_id)
            {
                let reason = "The failed attempt is still shutting down";
                tracing::warn!(
                    component = "admin",
                    nzo_id = %nzo_id,
                    mode = "replacement_nzb",
                    reason,
                    "Retry refused"
                );
                return Ok(RetryOutcome::Refused(reason.into()));
            }
            let old_job = self.store.get_job(nzo_id)?;
            let source: Option<AddJobOptions> = self
                .store
                .retry_source(nzo_id)?
                .and_then(|s| self.decode_retry_source_opts(&s.opts_json));
            if !gate.insert(nzo_id.to_string()) {
                let reason = "A retry of this job is already starting";
                tracing::warn!(
                    component = "admin",
                    nzo_id = %nzo_id,
                    mode = "replacement_nzb",
                    reason,
                    "Retry refused"
                );
                return Ok(RetryOutcome::Refused(reason.into()));
            }
            // Created last: dropping it locks the gate, which is still held here.
            let guard = RetryGateGuard {
                gate: &self.retry_gate,
                nzo_id,
            };
            (hist, old_job, source, guard)
        };
        // The new attempt keeps the old one's options; the History row only knows some.
        let pp_from_history = match hist.pp.as_str() {
            "R" => Some(PostProcessLevel::Repair),
            "U" => Some(PostProcessLevel::Unpack),
            _ => None,
        };
        let prev_cat = old_job
            .as_ref()
            .map(|j| j.category.as_str())
            .unwrap_or(hist.category.as_str())
            .trim();
        let explicit_category =
            (!prev_cat.is_empty() && prev_cat != "*" && !prev_cat.eq_ignore_ascii_case("Default"))
                .then(|| prev_cat.to_string())
                .or_else(|| {
                    source
                        .as_ref()
                        .and_then(|o| o.category.clone())
                        .filter(|c| {
                            let t = c.trim();
                            !t.is_empty() && t != "*" && !t.eq_ignore_ascii_case("Default")
                        })
                });
        let effective_password = password
            .or_else(|| {
                old_job
                    .as_ref()
                    .and_then(|j| j.password.clone())
                    .filter(|s| !s.is_empty())
            })
            .or_else(|| hist.password.clone().filter(|s| !s.is_empty()))
            .or_else(|| {
                source
                    .as_ref()
                    .and_then(|o| o.password.clone())
                    .filter(|s| !s.is_empty())
            });
        let opts = AddJobOptions {
            name: Some(hist.name.clone()).filter(|n| !n.starts_with("Trying to fetch NZB from ")),
            category: explicit_category,
            priority: old_job
                .as_ref()
                .map(|j| j.priority)
                .or(source.as_ref().and_then(|o| o.priority)),
            pp: old_job
                .as_ref()
                .map(|j| j.pp_level)
                .or(source.as_ref().and_then(|o| o.pp))
                .or(pp_from_history),
            script: Some(hist.script.clone()).filter(|s| !s.is_empty()),
            password: effective_password,
            failure_url: hist.failure_url.clone(),
            original_filename: (!filename.trim().is_empty()).then(|| filename.to_string()),
            ..Default::default()
        };
        let added = self.add_nzb_bytes(filename, raw, opts).await?;
        let safe_filename = sanitize_log_filename(filename);
        match added.nzo_ids.first() {
            Some(id) if added.accepted => {
                // A published failure keeps its job row until it is replaced.
                if old_job.is_some_and(|j| j.status == JobStatus::Failed) {
                    let _ = self.store.delete_job(nzo_id);
                }
                let _ = self.store.delete_history_item(nzo_id);
                tracing::info!(
                    component = "admin",
                    nzo_id = %nzo_id,
                    mode = "replacement_nzb",
                    new_nzo_id = %id,
                    filename = %safe_filename,
                    has_supplemental_nzb = true,
                    has_new_password,
                    "Retry accepted"
                );
                Ok(RetryOutcome::Started(id.clone()))
            }
            _ => {
                let reason = added
                    .rejected_reason
                    .unwrap_or_else(|| "The replacement NZB was not accepted".into());
                tracing::warn!(
                    component = "admin",
                    nzo_id = %nzo_id,
                    mode = "replacement_nzb",
                    filename = %safe_filename,
                    reason = %sanitize_log_filename(&reason),
                    "Retry refused"
                );
                Ok(RetryOutcome::Refused(reason))
            }
        }
    }

    /// Whether a failed job can skip downloading and re-run post-processing directly over
    /// its retained on-disk payload files in `work_dir`.
    pub fn can_repostprocess_failed_job(&self, nzo_id: &str) -> bool {
        if self.active_download_ids.lock().contains(nzo_id)
            || self.active_postproc_ids.lock().contains(nzo_id)
        {
            return false;
        }
        let Ok(Some(job)) = self.store.get_job(nzo_id) else {
            return false;
        };
        job.status == JobStatus::Failed
            && !job.published
            && work_dir_has_repostprocess_payload(&job.work_dir)
    }

    /// Re-run post-processing for a failed job keeping its already-downloaded files in
    /// `work_dir`, without re-downloading NNTP segments. Re-keys the attempt under a fresh
    /// ID directly into `JobStatus::Verifying` (the post-processing queue), clears stale
    /// checkpoints / failed `_UNPACK_<old_id>` staging, and applies an optional new password.
    pub fn retry_failed_job_postproc_only(
        self: &Arc<Self>,
        nzo_id: &str,
        new_password: Option<String>,
    ) -> Result<RetryOutcome> {
        let Some(_gate) = self.try_acquire_retry_gate(nzo_id) else {
            let reason = "A retry of this job is already starting";
            tracing::warn!(
                component = "admin",
                nzo_id = %nzo_id,
                mode = "postproc_only",
                reason,
                "Retry refused"
            );
            return Ok(RetryOutcome::Refused(reason.into()));
        };

        let Some(job) = self.store.get_job(nzo_id)? else {
            let reason = match self.store.get_history_item(nzo_id)? {
                None => "No such failed job",
                Some(h) if h.status != "Failed" => "Only failed jobs can be retried",
                Some(_) => "Downloaded files are no longer present; use full Retry instead",
            };
            tracing::warn!(
                component = "admin",
                nzo_id = %nzo_id,
                mode = "postproc_only",
                reason,
                "Retry refused"
            );
            return Ok(RetryOutcome::Refused(reason.into()));
        };

        if job.status != JobStatus::Failed {
            let reason = format!("Job is {}, not a failed attempt", job.status.as_str());
            tracing::warn!(
                component = "admin",
                nzo_id = %nzo_id,
                mode = "postproc_only",
                status = %job.status.as_str(),
                reason = %reason,
                "Retry refused"
            );
            return Ok(RetryOutcome::Refused(reason));
        }

        if self.active_download_ids.lock().contains(nzo_id)
            || self.active_postproc_ids.lock().contains(nzo_id)
        {
            let reason = "The failed attempt is still shutting down";
            tracing::warn!(
                component = "admin",
                nzo_id = %nzo_id,
                mode = "postproc_only",
                reason,
                "Retry refused"
            );
            return Ok(RetryOutcome::Refused(reason.into()));
        }

        if job.published || !work_dir_has_repostprocess_payload(&job.work_dir) {
            let reason = "Downloaded files are no longer present; use full Retry instead";
            tracing::warn!(
                component = "admin",
                nzo_id = %nzo_id,
                mode = "postproc_only",
                published = job.published,
                reason,
                "Retry refused"
            );
            return Ok(RetryOutcome::Refused(reason.into()));
        }

        let old_id = job.nzo_id.as_str();
        let has_new_password = new_password.is_some();
        let new_id = format!("NZBrush_nzo_{}", uuid::Uuid::new_v4().simple());
        // Hold `new_id` in `active_download_ids` until runtime cleanup finishes so the
        // post-processing worker cannot claim `new_id` mid-transition.
        let dl_claim = {
            self.active_download_ids.lock().insert(new_id.clone());
            RetryDownloadClaimGuard {
                active_downloads: &self.active_download_ids,
                nzo_id: new_id.clone(),
            }
        };

        self.pending_postproc.lock().remove(old_id);
        self.clear_clean_resume_cache_for_job(old_id);
        let dropped_du = self.paused_direct_unpack_cache.lock().remove(old_id);
        drop(dropped_du);

        if !self.store.rekey_failed_job_for_postproc_retry(
            old_id,
            &new_id,
            new_password.as_deref(),
        )? {
            let reason = "No such failed job";
            tracing::warn!(
                component = "admin",
                nzo_id = %old_id,
                mode = "postproc_only",
                reason,
                "Retry refused"
            );
            return Ok(RetryOutcome::Refused(reason.into()));
        }

        self.cancelled_jobs.lock().remove(old_id);
        self.clear_resume_pause_state(old_id);
        self.pp_provider_paused_jobs.lock().remove(old_id);
        {
            let mut pws = self.indexer_passwords.lock();
            if let Some(pw) = pws.remove(old_id) {
                pws.insert(new_id.clone(), pw);
            }
        }

        // Remove any stale `_UNPACK_<old_id>` staging left behind by a failed unpack attempt
        // so post-processing extracts cleanly from the preserved downloaded archives.
        let old_staging = job.work_dir.join(format!("_UNPACK_{old_id}"));
        if let Ok(meta) = std::fs::symlink_metadata(&old_staging) {
            if meta.is_dir() && !meta.file_type().is_symlink() {
                let _ = std::fs::remove_dir_all(&old_staging);
            }
        }

        tracing::info!(
            component = "admin",
            nzo_id = %old_id,
            mode = "postproc_only",
            new_nzo_id = %new_id,
            has_new_password,
            retry_count = job.retry_count + 1,
            "Retry accepted"
        );
        self.queue_was_active.store(true, Ordering::SeqCst);
        drop(dl_claim);
        self.notify_queue();
        Ok(RetryOutcome::Started(new_id))
    }

    /// Async wrapper for [`Self::retry_failed_job_postproc_only`] that offloads filesystem
    /// payload checks and stale staging cleanup onto a blocking worker thread.
    pub async fn retry_failed_job_postproc_only_async(
        self: &Arc<Self>,
        nzo_id: &str,
        new_password: Option<String>,
    ) -> Result<RetryOutcome> {
        let engine = Arc::clone(self);
        let id = nzo_id.to_string();
        tokio::task::spawn_blocking(move || {
            engine.retry_failed_job_postproc_only(&id, new_password)
        })
        .await
        .map_err(|e| NzbError::Storage(format!("Post-processing retry task failed: {e}")))?
    }

    /// Whether a History row can be retried right now (see [`Self::retry_job`]).
    pub fn history_retry_available(&self, nzo_id: &str) -> bool {
        self.store.history_retry_available(nzo_id).unwrap_or(false)
            && !self.active_download_ids.lock().contains(nzo_id)
    }

    /// Retry every retryable failed History row; returns the new attempt IDs.
    pub fn retry_all_failed(self: &Arc<Self>) -> Result<Vec<String>> {
        let failed = self.store.list_history(false, true, None, None)?;
        let mut retried = Vec::new();
        for h in failed {
            if let RetryOutcome::Started(id) = self.retry_job(&h.nzo_id, None, None)? {
                retried.push(id);
            }
        }
        Ok(retried)
    }
}
