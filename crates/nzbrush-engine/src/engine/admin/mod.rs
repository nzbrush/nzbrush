mod auto_backup;
mod benchmark;
pub(crate) use benchmark::BenchmarkSlot;
pub use benchmark::{NntpBenchmarkError, NntpBenchmarkReport};
mod diagnostics;
mod file_controls;
mod retry;
mod rpc;
mod updates;

pub(crate) use auto_backup::AutoBackupRunState;
pub use auto_backup::{
    auto_backup_dir, AutoBackupFileInfo, AutoBackupKind, AutoBackupRunReport, AutoBackupStatus,
};

use super::ingest::sanitize_log_filename;
use super::*;

/// Result of an atomic indexer create/update operation.
#[derive(Debug, Clone)]
pub struct IndexerSaveOutcome {
    pub indexer: IndexerConfig,
    pub url_changed: bool,
    pub key_changed: bool,
    pub key_cleared: bool,
    pub created: bool,
}

/// Outcome report from atomically restoring a configuration backup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreConfigReport {
    pub missing_credentials: Vec<MissingCredential>,
    pub preserved_admin_dir: bool,
    pub admin_dir_notice: Option<String>,
}

/// Error returned by atomic indexer mutations.
#[derive(Debug)]
pub enum IndexerMutationError {
    Validation(String),
    Conflict(String),
    Persistence(String),
}

impl std::fmt::Display for IndexerMutationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Validation(msg) | Self::Conflict(msg) => f.write_str(msg),
            Self::Persistence(msg) => write!(f, "Failed to persist configuration: {msg}"),
        }
    }
}

impl std::error::Error for IndexerMutationError {}

impl From<IndexerPolicyError> for IndexerMutationError {
    fn from(err: IndexerPolicyError) -> Self {
        match err {
            IndexerPolicyError::Validation(msg) => Self::Validation(msg),
            IndexerPolicyError::Conflict(msg) => Self::Conflict(msg),
        }
    }
}

impl From<NzbError> for IndexerMutationError {
    fn from(err: NzbError) -> Self {
        Self::Persistence(err.to_string())
    }
}

impl NzbEngine {
    /// Dispatch warning notifications for any expired or soon-expiring NNTP servers
    /// that have not already been alerted on the current UTC day.
    pub async fn check_and_notify_server_expiries(&self) -> Vec<String> {
        let alerts = self.pool.take_due_daily_expiry_alerts();
        let cfg = self.config_snapshot();
        let mut msgs = Vec::new();
        for (srv, msg) in alerts {
            self.notifier
                .dispatch(
                    &cfg,
                    NotifyEvent::Warning,
                    &format!("Provider Expiry Warning: {srv}"),
                    &msg,
                    None,
                    None,
                )
                .await;
            msgs.push(msg);
        }
        msgs
    }

    /// Live server add/update (updates both `Config` and active `ProviderPool`, and persists config).
    pub fn upsert_server(&self, server: ServerConfig) {
        {
            let mut cfg = self.config.lock();
            if let Some(pos) = cfg.servers.iter().position(|s| s.name == server.name) {
                cfg.servers[pos] = server.clone();
            } else {
                cfg.servers.push(server.clone());
            }
        }
        self.sync_configured_server(&server.name);
        let _ = self.persist_config();
    }

    /// Install a runtime-only provider without adding it to persisted configuration.
    pub fn upsert_server_live(&self, server: ServerConfig) {
        self.apply_live_provider(|_| Some(server));
    }

    /// Sync an already-persisted server configuration into the live `ProviderPool` and clear
    /// transient provider pause/backoff state without re-writing config.
    pub fn sync_configured_server(&self, name: &str) {
        // A newer save or deletion may have completed before this caller reached the pool.
        self.apply_live_provider(|cfg| cfg.servers.iter().find(|s| s.name == name).cloned());
    }

    fn apply_live_provider(
        &self,
        resolve: impl FnOnce(&nzbrush_core::config::Config) -> Option<ServerConfig>,
    ) {
        {
            let cfg = self.config.lock();
            let Some(server) = resolve(&cfg) else {
                return;
            };
            self.pool.upsert_server(cfg.runtime_server(server));
        }
        self.provider_auth_paused.store(false, Ordering::SeqCst);
        *self.provider_limit_backoff_until.lock() = None;
        *self.last_provider_pause_key.lock() = None;
        self.recorded_provider_warnings.lock().clear();
        self.pp_provider_paused_jobs.lock().clear();
        self.deferred_jobs.lock().clear();
        self.deferred_job_rounds.lock().clear();
        self.notify_queue();
    }

    /// Live server removal.
    pub fn remove_server(&self, name: &str) -> bool {
        let mut cfg = self.config.lock();
        let before = cfg.servers.len();
        cfg.servers.retain(|s| s.name != name);
        let removed = cfg.servers.len() != before;
        drop(cfg);
        let out = self.pool.remove_server(name) || removed;
        if out {
            let _ = self.persist_config();
        }
        out
    }

    /// Live category add/update.
    pub fn upsert_category(&self, cat: CategoryConfig) {
        {
            let mut cfg = self.config.lock();
            if let Some(pos) = cfg
                .categories
                .iter()
                .position(|c| c.name.eq_ignore_ascii_case(&cat.name))
            {
                cfg.categories[pos] = cat;
            } else {
                cfg.categories.push(cat);
            }
        }
        let _ = self.persist_config();
    }

    /// Live category removal (cannot remove default `*`).
    pub fn remove_category(&self, name: &str) -> bool {
        if name == "*" {
            return false;
        }
        let removed = {
            let mut cfg = self.config.lock();
            let before = cfg.categories.len();
            cfg.categories
                .retain(|c| !c.name.eq_ignore_ascii_case(name));
            cfg.categories.len() != before
        };
        if removed {
            let _ = self.persist_config();
        }
        removed
    }

    /// Parse an `nzf_id` (either `"<nzo_id>_<idx>"` or raw numeric `"<idx>"`) into `file_index`.
    pub fn parse_nzf_index(nzo_id: &str, token: &str) -> Option<usize> {
        let t = token.trim();
        if let Ok(idx) = t.parse::<usize>() {
            return Some(idx);
        }
        let prefix = format!("{nzo_id}_");
        if let Some(rest) = t.strip_prefix(&prefix) {
            return rest.parse::<usize>().ok();
        }
        // Fallback: take suffix after last `_`
        t.rsplit_once('_')
            .and_then(|(_, s)| s.parse::<usize>().ok())
    }

    /// Delete one or more job files by numeric index or `nzf_id` (supports comma-separated list).
    pub fn delete_job_files_by_nzf_ids(&self, nzo_id: &str, tokens_csv: &str) -> Result<bool> {
        let mut deleted_any = false;
        for tok in tokens_csv
            .split(',')
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            if let Some(idx) = Self::parse_nzf_index(nzo_id, tok) {
                if self.delete_job_file(nzo_id, idx)? {
                    deleted_any = true;
                }
            }
        }
        Ok(deleted_any)
    }

    /// Bulk-reorder files inside a job (`move_nzf_bulk`).
    pub fn move_job_files_bulk(
        &self,
        nzo_id: &str,
        nzf_ids_csv: &str,
        target_pos: usize,
    ) -> Result<bool> {
        let indices: Vec<usize> = nzf_ids_csv
            .split(',')
            .filter_map(|t| Self::parse_nzf_index(nzo_id, t))
            .collect();
        self.discard_paused_unpack(nzo_id);
        self.store.reorder_job_files(nzo_id, &indices, target_pos)
    }

    /// Bulk-reorder files inside a job by direction (`top`, `bottom`, `up`, `down`, or 0-based index) and step `size`.
    pub fn move_job_files_direction(
        &self,
        nzo_id: &str,
        nzf_ids_csv: &str,
        direction: &str,
        size: usize,
    ) -> Result<bool> {
        let indices: Vec<usize> = nzf_ids_csv
            .split(',')
            .filter_map(|t| Self::parse_nzf_index(nzo_id, t))
            .collect();
        self.discard_paused_unpack(nzo_id);
        self.store
            .move_job_files_direction(nzo_id, &indices, direction, size)
    }

    /// Sort active queue jobs by field and direction.
    pub fn sort_queue(&self, sort_by: &str, ascending: bool) -> Result<bool> {
        let ok = self.store.sort_active_jobs(sort_by, ascending)?;
        if ok {
            self.notify_queue();
        }
        Ok(ok)
    }

    pub fn change_job_category(&self, nzo_id: &str, new_cat: &str) -> Result<bool> {
        let Some(mut job) = self.store.get_job(nzo_id)? else {
            return Ok(false);
        };
        let old_category = job.category.clone();
        let cfg = self.config_snapshot();
        let resolved = resolve_category(
            &cfg,
            &CategoryInputs {
                explicit_api_cat: Some(new_cat),
                ..Default::default()
            },
            None,
            None,
            None,
        );
        let is_terminal = matches!(
            job.status,
            JobStatus::Completed | JobStatus::Failed | JobStatus::Deleted
        );
        let is_postproc_or_terminal = job.status.is_postproc() || is_terminal;
        let resume_in_postproc = resolved.priority == Priority::Force
            && job.status == JobStatus::Paused
            && !job.published
            && self.can_resume_in_postproc(&job).unwrap_or(false);
        job.category = resolved.category;
        job.pp_level = resolved.pp_level;
        job.script = resolved.script;
        if resolved.priority == Priority::Paused && is_postproc_or_terminal {
            if job.priority == Priority::Paused {
                job.priority = Priority::Normal;
            }
        } else {
            job.priority = resolved.priority;
            if job.priority == Priority::Paused {
                job.paused = true;
                if job.status == JobStatus::Queued {
                    job.status = JobStatus::Paused;
                }
            } else if job.priority == Priority::Force && !is_terminal {
                job.paused = false;
                if job.status == JobStatus::Paused {
                    job.status = if resume_in_postproc {
                        JobStatus::Verifying
                    } else {
                        JobStatus::Queued
                    };
                    job.fail_message.clear();
                }
            }
        }
        if !self
            .store
            .update_job_category_with_resume(&job, resume_in_postproc)?
        {
            return Ok(false);
        }
        if job.priority == Priority::Paused && !is_postproc_or_terminal {
            self.paused_jobs.lock().insert(nzo_id.to_string());
            self.stop_active_streams_for_job(nzo_id);
        } else {
            if job.priority == Priority::Force && !is_terminal {
                self.clear_resume_pause_state(nzo_id);
                self.pp_provider_paused_jobs.lock().remove(nzo_id);
                self.queue_was_active.store(true, Ordering::SeqCst);
            }
            self.refresh_active_streams_for_job(nzo_id, Some(&job.category), job.priority);
        }
        tracing::info!(
            component = "admin",
            nzo_id = %nzo_id,
            old_category = %old_category,
            new_category = %job.category,
            pp = job.pp_level.as_i32(),
            priority = %job.priority.label(),
            script = if job.script.is_empty() { "-" } else { job.script.as_str() },
            "Changed job category"
        );
        self.notify_queue();
        Ok(true)
    }

    pub fn change_job_options(
        &self,
        nzo_id: &str,
        name: Option<String>,
        pp: Option<PostProcessLevel>,
        script: Option<String>,
        password: Option<String>,
    ) -> Result<bool> {
        if !self.store.edit_job_options(
            nzo_id,
            name.as_deref(),
            pp,
            script.as_deref(),
            password.as_deref(),
        )? {
            return Ok(false);
        }
        let Some(job) = self.store.get_job(nzo_id)? else {
            return Ok(false);
        };
        let password_updated = password.is_some();
        tracing::info!(
            component = "admin",
            nzo_id = %nzo_id,
            name = %sanitize_log_filename(&job.name),
            pp = job.pp_level.as_i32(),
            script = if job.script.is_empty() { "-" } else { job.script.as_str() },
            password_updated,
            "Updated job options"
        );
        Ok(true)
    }

    pub fn delete_job(&self, nzo_id: &str, del_files: bool) -> Result<bool> {
        let rep = self.delete_job_detailed(nzo_id, del_files)?;
        Ok(rep.record_removed)
    }

    /// Delete an active job from the queue and optionally delete its working directory,
    /// explicitly reporting filesystem deletion failures instead of ignoring them. A job a
    /// post-processing worker holds (including one fetching PAR2 volumes, which the Queue
    /// lists as Fetching) is refused: it must be cancelled first so the worker never loses
    /// its files mid-stage.
    fn refused_delete_report(
        nzo_id: &str,
        name: String,
        del_files: bool,
        reason: &str,
    ) -> DeleteItemReport {
        DeleteItemReport {
            nzo_id: nzo_id.to_string(),
            name,
            record_removed: false,
            files_requested: del_files,
            files_deleted: false,
            target_path: None,
            file_error: Some(reason.to_string()),
        }
    }

    fn delete_record_target_fs(
        &self,
        cfg: &Config,
        nzo_id: &str,
        target: Option<&Path>,
        history_record_name: Option<&str>,
    ) -> (bool, Option<String>) {
        let Some(p) = target else {
            let _ = self.sweep_target_fs_staging_for_job(cfg, nzo_id);
            return (true, None);
        };
        // Serialize deletion against in-progress merges. A history row no
        // longer owns an entire folder once another publication shares it.
        let _publish_guard = history_record_name.map(|_| self.publish_lock.lock());
        let deletable_roots = deletable_roots_for_config(cfg);
        let canon_admin = canonical_or_normalized(&cfg.admin_dir);
        let canon_p = canonical_or_normalized(p);
        let is_protected =
            is_protected_root_dir(&canon_p, cfg) || canon_p.starts_with(&canon_admin);
        let outcome = if is_protected {
            Err(if history_record_name.is_some() {
                format!(
                    "Refused to delete protected root/category/admin directory '{}'",
                    p.display()
                )
            } else {
                "Refused to delete protected root or admin directory".into()
            })
        } else if !p.exists() {
            Ok(())
        } else if history_record_name.is_none()
            && self.is_dir_shared_with_other_records(&canon_p, nzo_id)
        {
            Err(format!(
                "Refused to delete working directory '{}' because another job or history record still references it",
                p.display()
            ))
        } else if let Err(e) = assert_within_allowed_roots(p, &deletable_roots) {
            Err(format!("Path safety check failed: {e}"))
        } else if let Some(rec_name) = history_record_name {
            if p.is_dir() {
                let shared_with_other = self.is_dir_shared_with_other_records(&canon_p, nzo_id);
                let job_owned_name = is_job_owned_directory(&canon_p, rec_name, nzo_id, cfg);
                let merged = !matches!(
                    self.store
                        .get_state_meta_i64(&crate::postproc::shared_destination_key(&canon_p)),
                    Ok(None)
                );
                if merged || shared_with_other || !job_owned_name {
                    Err(format!(
                        "Refused to recursively delete shared or non-job-specific directory '{}'",
                        p.display()
                    ))
                } else {
                    std::fs::remove_dir_all(p)
                        .map_err(|e| format!("Failed to delete '{}': {e}", p.display()))
                }
            } else {
                std::fs::remove_file(p)
                    .map_err(|e| format!("Failed to delete '{}': {e}", p.display()))
            }
        } else {
            std::fs::remove_dir_all(p)
                .map_err(|e| format!("Failed to remove working directory '{}': {e}", p.display()))
        };
        let _ = self.sweep_target_fs_staging_for_job(cfg, nzo_id);
        match outcome {
            Ok(()) => (true, None),
            Err(err) => (false, Some(err)),
        }
    }

    pub fn delete_job_detailed(&self, nzo_id: &str, del_files: bool) -> Result<DeleteItemReport> {
        if self.active_postproc_ids.lock().contains(nzo_id) {
            let name = self
                .store
                .get_job(nzo_id)?
                .map(|j| j.name)
                .unwrap_or_default();
            let reason = "Post-processing is running; cancel it before deleting";
            tracing::warn!(
                component = "admin",
                nzo_id = %nzo_id,
                name = %sanitize_log_filename(&name),
                del_files,
                reason,
                "Refused to delete job while post-processing is active"
            );
            return Ok(Self::refused_delete_report(nzo_id, name, del_files, reason));
        }
        self.cancelled_jobs.lock().insert(nzo_id.to_string());
        if del_files {
            self.cancelled_del_files_jobs
                .lock()
                .insert(nzo_id.to_string());
        } else {
            self.cancelled_del_files_jobs.lock().remove(nzo_id);
        }
        self.abort_active_streams_for_job(nzo_id);
        self.deferred_jobs.lock().remove(nzo_id);
        self.deferred_job_rounds.lock().remove(nzo_id);
        self.pending_postproc.lock().remove(nzo_id);
        self.clear_clean_resume_cache_for_job(nzo_id);
        let Some(job) = self.store.get_job(nzo_id)? else {
            return Ok(Self::refused_delete_report(
                nzo_id,
                String::new(),
                del_files,
                "Job not found in queue",
            ));
        };
        let existed = self.store.delete_job(nzo_id)?;
        let work_dir = job.work_dir.clone();
        let target_path = Some(work_dir.to_string_lossy().into_owned());
        let (files_deleted, file_error) = if del_files {
            let cfg = self.config_snapshot();
            self.delete_record_target_fs(&cfg, nzo_id, Some(&work_dir), None)
        } else {
            (false, None)
        };

        let safe_job_name = sanitize_log_filename(&job.name);
        if let Some(ref err) = file_error {
            let safe_err = sanitize_log_filename(err);
            emit_dual_log!(
                self,
                0,
                "queue",
                &safe_err,
                tracing::warn!(
                    component = "queue",
                    nzo_id = %nzo_id,
                    name = %safe_job_name,
                    del_files,
                    "{safe_err}"
                )
            );
        } else {
            emit_dual_log!(
                self,
                1,
                "queue",
                &format!("Deleted job '{safe_job_name}' (del_files={del_files})"),
                tracing::info!(
                    component = "queue",
                    nzo_id = %nzo_id,
                    name = %safe_job_name,
                    del_files,
                    files_deleted,
                    "Deleted job from queue"
                )
            );
        }

        if existed {
            self.notify_queue();
        }
        Ok(DeleteItemReport {
            nzo_id: nzo_id.to_string(),
            name: job.name,
            record_removed: existed,
            files_requested: del_files,
            files_deleted,
            target_path,
            file_error,
        })
    }

    /// Delete a history record and optionally remove its output file or directory safely
    /// within allowed roots, reporting exact filesystem errors when removal fails.
    pub fn delete_history_item_detailed(
        &self,
        nzo_id: &str,
        del_files: bool,
    ) -> Result<DeleteItemReport> {
        // Active History rows are jobs the PP side owns. A waiting one can be dropped like
        // a queue item; the queue delete refuses a running one.
        if self
            .store
            .get_job(nzo_id)?
            .is_some_and(|j| j.status.is_postproc())
        {
            return self.delete_job_detailed(nzo_id, del_files);
        }
        let Some(rec) = self.store.get_history_item(nzo_id)? else {
            return Ok(Self::refused_delete_report(
                nzo_id,
                String::new(),
                del_files,
                "History entry not found",
            ));
        };
        let removed = self.store.delete_history_item(nzo_id)?;
        if removed && rec.status == "Deleted" {
            self.sweep_rpc_retired()?;
        }
        let raw_target = if !rec.storage.trim().is_empty() {
            Some(PathBuf::from(&rec.storage))
        } else if !rec.path.trim().is_empty() {
            Some(PathBuf::from(&rec.path))
        } else {
            None
        };
        let target_path = raw_target
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned());
        let (files_deleted, file_error) = if del_files {
            let cfg = self.config_snapshot();
            self.delete_record_target_fs(&cfg, nzo_id, raw_target.as_deref(), Some(&rec.name))
        } else {
            (false, None)
        };

        if let Some(ref err) = file_error {
            let safe_err = sanitize_log_filename(err);
            emit_dual_log!(
                self,
                0,
                "history",
                &safe_err,
                tracing::warn!(
                    component = "history",
                    nzo_id = %nzo_id,
                    name = %sanitize_log_filename(&rec.name),
                    del_files,
                    "{safe_err}"
                )
            );
        }

        if removed {
            self.notify_queue();
        }
        Ok(DeleteItemReport {
            nzo_id: nzo_id.to_string(),
            name: rec.name,
            record_removed: removed,
            files_requested: del_files,
            files_deleted,
            target_path,
            file_error,
        })
    }

    /// Returns true if any other history record (archived or active) or active queue job
    /// references `canon_dir` or a path inside `canon_dir`.
    pub(in crate::engine) fn is_dir_shared_with_other_records(
        &self,
        canon_dir: &Path,
        excluding_nzo_id: &str,
    ) -> bool {
        let mut all_hist = self
            .store
            .list_history(false, false, None, None)
            .unwrap_or_default();
        all_hist.extend(
            self.store
                .list_history(true, false, None, None)
                .unwrap_or_default(),
        );
        for h in all_hist {
            if h.nzo_id == excluding_nzo_id {
                continue;
            }
            for raw in [&h.storage, &h.path] {
                let t = raw.trim();
                if t.is_empty() {
                    continue;
                }
                let cp = canonical_or_normalized(Path::new(t));
                if cp == canon_dir || cp.starts_with(canon_dir) {
                    return true;
                }
            }
        }
        for j in self.store.list_work_dir_owner_jobs().unwrap_or_default() {
            if j.nzo_id == excluding_nzo_id {
                continue;
            }
            let cp = canonical_or_normalized(&j.work_dir);
            if cp == canon_dir || cp.starts_with(canon_dir) || canon_dir.starts_with(&cp) {
                return true;
            }
        }
        false
    }

    pub fn upsert_sorting_rule(&self, rule: SortingRule) {
        self.update_config(|cfg| {
            if let Some(existing) = cfg
                .sorting
                .iter_mut()
                .find(|r| r.name.eq_ignore_ascii_case(&rule.name))
            {
                *existing = rule;
            } else {
                cfg.sorting.push(rule);
            }
        });
    }

    pub fn remove_sorting_rule(&self, name: &str) -> bool {
        let mut removed = false;
        self.update_config(|cfg| {
            let before = cfg.sorting.len();
            cfg.sorting.retain(|r| !r.name.eq_ignore_ascii_case(name));
            removed = cfg.sorting.len() != before;
        });
        removed
    }

    pub fn reorder_sorting_rules(&self, ordered_names: &[String]) {
        self.update_config(|cfg| {
            let mut remaining = std::mem::take(&mut cfg.sorting);
            let mut next = Vec::with_capacity(remaining.len());
            for name in ordered_names {
                if let Some(pos) = remaining
                    .iter()
                    .position(|r| r.name.eq_ignore_ascii_case(name))
                {
                    next.push(remaining.remove(pos));
                }
            }
            next.extend(remaining);
            cfg.sorting = next;
        });
    }

    pub fn upsert_notification(&self, ch: NotificationChannel) {
        self.update_config(|cfg| {
            if let Some(existing) = cfg
                .notifications
                .iter_mut()
                .find(|c| c.name.eq_ignore_ascii_case(&ch.name))
            {
                *existing = ch;
            } else {
                cfg.notifications.push(ch);
            }
        });
    }

    pub fn remove_notification(&self, name: &str) -> bool {
        let mut removed = false;
        self.update_config(|cfg| {
            let before = cfg.notifications.len();
            cfg.notifications
                .retain(|c| !c.name.eq_ignore_ascii_case(name));
            removed = cfg.notifications.len() != before;
        });
        removed
    }

    pub fn upsert_schedule(&self, item: ScheduleItem) {
        self.update_config(|cfg| {
            if let Some(existing) = cfg.schedules.iter_mut().find(|s| s.id == item.id) {
                *existing = item;
            } else {
                cfg.schedules.push(item);
            }
        });
    }

    pub fn remove_schedule(&self, id: &str) -> bool {
        let mut removed = false;
        self.update_config(|cfg| {
            let before = cfg.schedules.len();
            cfg.schedules.retain(|s| s.id != id);
            removed = cfg.schedules.len() != before;
        });
        removed
    }

    pub fn save_rss_feed_atomic(&self, feed: RssFeedConfig) -> Result<()> {
        let mut urls_to_clear = feed.effective_uris();
        self.try_update_config_with::<_, NzbError, _>(|cfg| {
            if let Some(existing) = cfg
                .rss_feeds
                .iter_mut()
                .find(|f| f.name.eq_ignore_ascii_case(&feed.name))
            {
                urls_to_clear.extend(existing.effective_uris());
                *existing = feed;
            } else {
                cfg.rss_feeds.push(feed);
            }
            Ok(())
        })?;
        for url in urls_to_clear {
            self.http_scheduler.clear_auth_failure_for_url(&url);
        }
        Ok(())
    }

    pub fn upsert_rss_feed(&self, feed: RssFeedConfig) {
        let _ = self.save_rss_feed_atomic(feed);
    }

    pub fn remove_rss_feed_atomic(&self, name: &str) -> Result<bool> {
        self.try_update_config_with::<_, NzbError, _>(|cfg| {
            let before = cfg.rss_feeds.len();
            cfg.rss_feeds.retain(|f| !f.name.eq_ignore_ascii_case(name));
            Ok(cfg.rss_feeds.len() != before)
        })
    }

    pub fn remove_rss_feed(&self, name: &str) -> bool {
        self.remove_rss_feed_atomic(name).unwrap_or(false)
    }

    /// Atomically validate, merge, version, persist to disk, and publish an indexer save.
    pub fn save_indexer_atomic(
        &self,
        input: IndexerFormInput,
    ) -> std::result::Result<IndexerSaveOutcome, IndexerMutationError> {
        self.save_indexer_target_atomic(input, None)
    }

    pub fn save_indexer_target_atomic(
        &self,
        input: IndexerFormInput,
        expected_id: Option<&str>,
    ) -> std::result::Result<IndexerSaveOutcome, IndexerMutationError> {
        let mut prev_url: Option<String> = None;
        let outcome = self.try_update_config_with::<_, IndexerMutationError, _>(|cfg| {
            normalize_loaded_indexers(cfg);
            let existing_pos = input.target_position(&cfg.indexers, expected_id)?;
            let existing_snapshot = existing_pos.map(|pos| cfg.indexers[pos].clone());
            prev_url = existing_snapshot.as_ref().map(|i| i.url.clone());
            let resolution = resolve_indexer_save(existing_snapshot.as_ref(), &input, || {
                cfg.next_indexer_credential_version()
            })?;
            if let Some(pos) = existing_pos {
                cfg.indexers[pos] = resolution.indexer.clone();
            } else {
                cfg.indexers.push(resolution.indexer.clone());
            }
            Ok(IndexerSaveOutcome {
                indexer: resolution.indexer,
                url_changed: resolution.url_changed,
                key_changed: resolution.key_changed,
                key_cleared: resolution.key_cleared,
                created: resolution.created,
            })
        })?;
        self.http_scheduler
            .clear_auth_failure_for_url(&outcome.indexer.url);
        if let Some(old_url) = prev_url {
            self.http_scheduler.clear_auth_failure_for_url(&old_url);
        }
        Ok(outcome)
    }

    /// Atomically remove an indexer by name (case-insensitive), verifying `expected_version`
    /// and `expected_revision` if supplied, bumping `indexer_version_counter`, persisting to disk
    /// first, then publishing.
    pub fn remove_indexer_atomic(
        &self,
        name: &str,
        expected_version: Option<u64>,
        expected_revision: Option<u64>,
    ) -> std::result::Result<bool, IndexerMutationError> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(IndexerMutationError::Validation(
                "Missing indexer 'name'".into(),
            ));
        }
        let mut removed_id: Option<String> = None;
        let removed = self.try_update_config_with(|cfg| {
            normalize_loaded_indexers(cfg);
            let Some(pos) = cfg
                .indexers
                .iter()
                .position(|i| i.name.eq_ignore_ascii_case(trimmed))
            else {
                if let Some(expected) = expected_version {
                    return Err(IndexerMutationError::Conflict(format!(
                        "Indexer '{trimmed}' no longer exists (expected credential_version {expected})"
                    )));
                }
                if let Some(expected) = expected_revision {
                    return Err(IndexerMutationError::Conflict(format!(
                        "Indexer '{trimmed}' no longer exists (expected revision {expected})"
                    )));
                }
                return Ok(false);
            };
            if let Some(expected) = expected_version {
                let actual = cfg.indexers[pos].credential_version;
                if actual != expected {
                    return Err(IndexerMutationError::Conflict(format!(
                        "Indexer '{trimmed}' was modified concurrently (expected credential_version {expected}, current {actual})"
                    )));
                }
            }
            if let Some(expected) = expected_revision {
                let actual = cfg.indexers[pos].revision;
                if actual != expected {
                    return Err(IndexerMutationError::Conflict(format!(
                        "Indexer '{trimmed}' was modified concurrently (expected revision {expected}, current {actual})"
                    )));
                }
            }
            let removed = cfg.indexers.remove(pos);
            removed_id = Some(removed.id);
            let _ = cfg.next_indexer_credential_version();
            Ok(true)
        })?;
        if let Some(id) = removed_id {
            let _ = self.store.delete_indexer_api_calls(&id);
        }
        Ok(removed)
    }

    pub fn active_web_sessions(&self) -> Result<Vec<nzbrush_core::state::WebSession>> {
        self.store.active_web_sessions()
    }

    pub fn create_web_session(&self, session: &nzbrush_core::state::WebSession) -> Result<()> {
        self.store.create_web_session(session)
    }

    pub fn renew_web_session(&self, verifier: &str, now: i64, expires_at: i64) -> Result<bool> {
        self.store.renew_web_session(verifier, now, expires_at)
    }

    pub fn revoke_web_sessions(&self, verifier: Option<&str>) -> Result<()> {
        self.store.revoke_web_sessions(verifier)
    }

    /// Return the durable SQLite state store.
    pub fn state_store(&self) -> &Arc<StateStore> {
        &self.store
    }

    /// Return the current rolling-window API call quota status for `idx`.
    /// When unlimited, defaults to a 24-hour rolling window so the UI can still display
    /// recent API usage.
    pub fn indexer_api_quota_status(
        &self,
        idx: &IndexerConfig,
    ) -> nzbrush_core::state::IndexerApiQuotaStatus {
        let window_hours = idx
            .api_limit_window_hours
            .unwrap_or(nzbrush_core::config::DEFAULT_INDEXER_API_LIMIT_WINDOW_HOURS);
        let now_secs = Timestamp::now().as_second();
        self.store
            .indexer_api_quota_status(&idx.id, idx.api_limit_count, window_hours, now_secs)
            .unwrap_or(nzbrush_core::state::IndexerApiQuotaStatus {
                used: 0,
                limit: idx.api_limit_count,
                window_hours,
                remaining: idx.api_limit_count,
                exceeded: false,
                retry_after_secs: None,
            })
    }

    /// Atomically restore a loaded configuration, preserving the live `admin_dir` so
    /// `nzbrush.toml`, `StateStore`, and `SecretStore` stay consistent, stripping any
    /// `SECRET_MASK` or `sec:` placeholders across all sections (NEVER auto-reusing local old
    /// Indexer/RSS/server keys by name), normalizing and validating all indexers, assigning fresh
    /// IDs and strictly higher credential versions, persisting to disk first, and publishing only
    /// on persistence success.
    ///
    /// Returns a [`RestoreConfigReport`] detailing missing credentials and whether `admin_dir`
    /// was preserved.
    pub fn restore_config_atomic_with_report(
        &self,
        mut loaded: Config,
        preserve_keys: bool,
    ) -> Result<RestoreConfigReport> {
        let auth_epoch_before = self.auth_epoch();
        let report = self.try_update_config_with::<_, NzbError, _>(|cfg| {
            let live_admin_dir = cfg.admin_dir.clone();
            let preserved_admin_dir = loaded.admin_dir != live_admin_dir;
            let admin_dir_notice = if preserved_admin_dir {
                let requested = loaded.admin_dir.display().to_string();
                let preserved = live_admin_dir.display().to_string();
                loaded.admin_dir = live_admin_dir;
                Some(format!(
                    "Preserved live admin_dir '{preserved}' instead of backup admin_dir '{requested}' to keep the live secret store and state database consistent"
                ))
            } else {
                None
            };

            let floor = cfg
                .indexer_version_counter
                .max(
                    cfg.indexers
                        .iter()
                        .map(|i| i.credential_version)
                        .max()
                        .unwrap_or(0),
                )
                .max(loaded.indexer_version_counter)
                .max(
                    loaded
                        .indexers
                        .iter()
                        .map(|i| i.credential_version)
                        .max()
                        .unwrap_or(0),
                );

            normalize_loaded_indexers(&mut loaded);
            let missing_credentials = loaded.sanitize_restored_credentials(preserve_keys);
            loaded.indexer_version_counter = floor;
            for i in 0..loaded.indexers.len() {
                let valid_url =
                    validate_indexer_url(&loaded.indexers[i].url).map_err(NzbError::Config)?;
                let next_ver = loaded.next_indexer_credential_version();
                loaded.indexers[i].url = valid_url;
                loaded.indexers[i].id = uuid::Uuid::new_v4().to_string();
                loaded.indexers[i].credential_version = next_ver;
                loaded.indexers[i].revision = 1;
            }
            if loaded.indexers.is_empty() {
                let _ = loaded.next_indexer_credential_version();
            }

            *cfg = loaded;
            Ok(RestoreConfigReport {
                missing_credentials,
                preserved_admin_dir,
                admin_dir_notice,
            })
        })?;
        if self.auth_epoch() == auth_epoch_before {
            self.auth_epoch.fetch_add(1, Ordering::SeqCst);
            self.notify_queue();
        }
        if let Some(ref notice) = report.admin_dir_notice {
            tracing::warn!(component = "config", "{notice}");
        }
        self.http_scheduler.clear_all_auth_failures();
        Ok(report)
    }

    pub fn restore_config_atomic(&self, loaded: Config) -> Result<()> {
        let _ = self.restore_config_atomic_with_report(loaded, true)?;
        Ok(())
    }

    pub fn upsert_indexer(&self, idx: IndexerConfig) {
        let trimmed_key = idx.api_key.trim();
        let submitted_masked_key = trimmed_key == SECRET_MASK;
        let key_intent = if trimmed_key.is_empty() {
            IndexerKeyIntent::Clear
        } else if submitted_masked_key {
            IndexerKeyIntent::Keep
        } else {
            IndexerKeyIntent::Replace(trimmed_key.to_string())
        };
        let input = IndexerFormInput {
            name: idx.name,
            url: Some(idx.url),
            key_intent,
            enabled: Some(idx.enabled),
            categories: Some(idx.categories),
            expected_version: None,
            expected_revision: None,
            submitted_masked_key,
            use_proxy: Some(idx.use_proxy),
            api_limit_count: Some(idx.api_limit_count),
            api_limit_window_hours: Some(idx.api_limit_window_hours),
        };
        let _ = self.save_indexer_atomic(input);
    }

    pub fn remove_indexer(&self, name: &str) -> bool {
        self.remove_indexer_atomic(name, None, None)
            .unwrap_or(false)
    }

    pub fn delete_job_file(&self, nzo_id: &str, file_index: usize) -> Result<bool> {
        self.clean_resume_cache
            .lock()
            .remove(&(nzo_id.to_string(), file_index));
        self.clean_par2_cache.lock().remove(nzo_id);
        self.discard_paused_unpack(nzo_id);
        let files = self.store.get_job_files(nzo_id)?;
        if let Some(f) = files.into_iter().find(|f| f.file_index == file_index) {
            self.store.mark_job_file_deleted(nzo_id, file_index)?;
            self.propagation_post_date_epoch
                .fetch_add(1, Ordering::AcqRel);
            self.propagation_post_date_cache.lock().remove(nzo_id);
            if let Some(job) = self.store.get_job(nzo_id)? {
                let p = job.work_dir.join(&f.filename);
                if p.exists() {
                    let _ = std::fs::remove_file(p);
                }
            }
            return Ok(true);
        }
        Ok(false)
    }

    /// Reorder job in queue (`switch` API: move `nzo_id` to 0-based `target_index`).
    pub fn switch_job_position(&self, nzo_id: &str, target_index: usize) -> Result<bool> {
        Ok(self
            .switch_job_by_target(nzo_id, &target_index.to_string())?
            .is_some())
    }

    /// Reorder job in queue accepting EITHER a numeric 0-based target index OR another `nzo_id`.
    /// Returns `Ok(Some((new_position, priority_i32)))` when moved, or `Ok(None)` if not found
    /// or if either source or target is in post-processing.
    pub fn switch_job_by_target(&self, nzo_id: &str, target: &str) -> Result<Option<(usize, i32)>> {
        let res = self.store.switch_movable_job_tx(nzo_id, target)?;
        if res.is_some() {
            self.notify_queue();
        }
        Ok(res)
    }

    /// Atomically move one or more movable queue jobs within their priority tier(s).
    /// Supports `top`, `bottom`, `up`, `down`, `before:<nzo_id>`, and `after:<nzo_id>`.
    pub fn move_queue_jobs(
        &self,
        ids: &[&str],
        target_spec: &str,
    ) -> Result<std::result::Result<nzbrush_core::state::QueueMoveReport, String>> {
        use nzbrush_core::state::QueueMoveTarget;

        let trimmed = target_spec.trim();
        let parsed = if trimmed.eq_ignore_ascii_case("top") {
            QueueMoveTarget::Top
        } else if trimmed.eq_ignore_ascii_case("bottom") {
            QueueMoveTarget::Bottom
        } else if trimmed.eq_ignore_ascii_case("up") {
            QueueMoveTarget::Up
        } else if trimmed.eq_ignore_ascii_case("down") {
            QueueMoveTarget::Down
        } else if trimmed
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("before:"))
        {
            let anchor = trimmed[7..].trim();
            if anchor.is_empty() {
                return Ok(Err(format!("Invalid queue move target '{target_spec}'")));
            }
            QueueMoveTarget::Before(anchor)
        } else if trimmed
            .get(..6)
            .is_some_and(|p| p.eq_ignore_ascii_case("after:"))
        {
            let anchor = trimmed[6..].trim();
            if anchor.is_empty() {
                return Ok(Err(format!("Invalid queue move target '{target_spec}'")));
            }
            QueueMoveTarget::After(anchor)
        } else {
            return Ok(Err(format!("Invalid queue move target '{target_spec}'")));
        };

        let res = self.store.move_movable_jobs_tx(ids, parsed)?;
        if let Ok(ref rep) = res {
            if rep.moved > 0 {
                self.notify_queue();
            }
        }
        Ok(res)
    }

    #[doc(hidden)]
    pub fn set_par2_fetch_for_test(
        &self,
        nzo_id: &str,
        missing_and_selected_bytes: Option<(u64, u64)>,
    ) {
        match missing_and_selected_bytes {
            Some((missing_bytes, selected_bytes)) => {
                let cancel = PostProcCancel::default();
                cancel
                    .fetch
                    .selected_bytes
                    .store(selected_bytes, Ordering::Release);
                cancel
                    .fetch
                    .missing_bytes
                    .store(missing_bytes, Ordering::Release);
                cancel.fetch.active.store(true, Ordering::Release);
                self.postproc_cancel
                    .lock()
                    .insert(nzo_id.to_string(), (1, cancel));
            }
            None => {
                self.postproc_cancel.lock().remove(nzo_id);
            }
        }
    }

    fn claim_target_fs_staging_for_trash(
        &self,
        raw_nzo_id: &str,
        src_path: &Path,
        trash_path: &Path,
    ) -> bool {
        let active_dl = self.active_download_ids.lock();
        let active_pp = self.active_postproc_ids.lock();
        if active_dl.contains(raw_nzo_id) || active_pp.contains(raw_nzo_id) {
            return false;
        }
        let Ok(meta) = std::fs::symlink_metadata(src_path) else {
            return false;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return false;
        }
        std::fs::rename(src_path, trash_path).is_ok()
    }

    pub(in crate::engine) fn sweep_target_fs_staging_for_job(
        &self,
        cfg: &Config,
        nzo_id: &str,
    ) -> usize {
        let safe_id = nzbrush_core::nzb::sanitize_filename(nzo_id);
        if safe_id.is_empty() {
            return 0;
        }
        let mut known_job_ids = HashMap::with_capacity(1);
        known_job_ids.insert(safe_id, nzo_id.to_string());
        crate::postproc::sweep_orphaned_target_fs_staging_dirs(
            cfg,
            &known_job_ids,
            |raw_nzo_id, src_path, trash_path| {
                self.claim_target_fs_staging_for_trash(raw_nzo_id, src_path, trash_path)
            },
        )
    }

    // Only retire newly finalized, instance-owned scratch. Never infer
    // ownership from a directory name alone, or sweep arbitrary orphan paths.
    fn retire_recovered_scratch(&self, job: &JobRecord, cfg: &Config) {
        let work = &job.work_dir;
        let Some(name) = work.file_name().and_then(|n| n.to_str()) else {
            return;
        };
        let Some(uuid) = name.strip_prefix("NZBrush_nzo_") else {
            return;
        };
        if uuid.len() != 32
            || !uuid.bytes().all(|b| b.is_ascii_hexdigit())
            || !job.published
            || job.status != JobStatus::Completed
            || work.parent() != Some(cfg.download_dir.as_path())
            || work.is_symlink()
            || !work.join("__nzbrush_job.nzb").is_file()
            || self.store.is_work_dir_owned(work, None).unwrap_or(true)
        {
            return;
        }
        let (Ok(scratch), Some(dest), Ok(complete)) = (
            work.canonicalize(),
            job.final_dir.as_ref().and_then(|p| p.canonicalize().ok()),
            cfg.complete_dir.canonicalize(),
        ) else {
            return;
        };
        if dest.starts_with(&scratch)
            || scratch.starts_with(&dest)
            || complete.starts_with(&scratch)
            || scratch.starts_with(&complete)
        {
            return;
        }
        crate::postproc::retire_work_dir_after_publish(work, Some(&complete));
    }

    pub fn startup_repair_pending(&self) -> bool {
        self.startup_repair_pending.load(Ordering::Acquire)
    }

    /// On a failed repair keep the management API available, but do not start
    /// workers against a partially recovered queue. Retries may race a UI restore.
    pub fn repair_before_workers(&self) {
        let _guard = self.restore_gate.write();
        let failed = self.queue_repair().is_err();
        let previous = self.startup_repair_pending.swap(failed, Ordering::AcqRel);
        if failed {
            const MSG: &str = "Queue recovery failed. Background workers are stopped until automatic retry succeeds.";
            tracing::error!("{MSG}");
            if !previous {
                let _ = self.record_warning("ERROR", MSG);
            }
        } else if previous {
            tracing::info!("Queue recovery succeeded; starting background workers");
        }
    }

    pub fn queue_repair(&self) -> Result<QueueRepairReport> {
        self.sweep_rpc_retired()?;
        let cfg = self.config_snapshot();
        let dl_dir = cfg.download_dir.clone();
        let script_can_fail = cfg.script_can_fail;
        // Jobs a worker holds right now are not interrupted; leave them to it.
        let mut busy = self.active_download_ids.lock().clone();
        busy.extend(self.active_postproc_ids.lock().iter().cloned());
        let report = self
            .store
            .queue_repair_with(&dl_dir, &busy, script_can_fail)?;
        for nzo_id in &report.finalized_published_ids {
            self.clear_clean_resume_cache_for_job(nzo_id);
            if let Ok(Some(job)) = self.store.get_job(nzo_id) {
                let _ = self.record_history_entry(&job, 0, 0);
                self.retire_recovered_scratch(&job, &cfg);
            }
        }
        // Only sweep orphaned target-FS staging dirs belonging to jobs known to THIS instance's
        // StateStore (protecting other instances sharing the same NAS/target mount), and atomically
        // re-check busy status + rename to a private trash path while holding the active-job locks
        // so a concurrent worker claiming a job can never experience a TOCTOU deletion.
        let mut known_job_ids: HashMap<String, String> = HashMap::new();
        if let Ok(jobs) = self.store.list_work_dir_owner_jobs() {
            for j in jobs {
                known_job_ids.insert(nzbrush_core::nzb::sanitize_filename(&j.nzo_id), j.nzo_id);
            }
        }
        for archived in [false, true] {
            if let Ok(hist) = self.store.list_history(archived, false, None, None) {
                for h in hist {
                    known_job_ids
                        .entry(nzbrush_core::nzb::sanitize_filename(&h.nzo_id))
                        .or_insert(h.nzo_id);
                }
            }
        }
        let swept_target_staging = crate::postproc::sweep_orphaned_target_fs_staging_dirs(
            &cfg,
            &known_job_ids,
            |raw_nzo_id, src_path, trash_path| {
                self.claim_target_fs_staging_for_trash(raw_nzo_id, src_path, trash_path)
            },
        );
        if swept_target_staging > 0 {
            tracing::info!(
                component = "admin",
                swept_target_staging,
                "Swept orphaned target-filesystem post-processing staging directories"
            );
        }
        let repaired_anything = report.reset_jobs > 0
            || report.finalized_published_jobs > 0
            || !report.finalized_published_ids.is_empty()
            || !report.recovered_orphans.is_empty()
            || !report.unrecoverable_orphans.is_empty()
            || !report.pruned_duplicate_orphans.is_empty()
            || !report.resumed_postproc_ids.is_empty()
            || !report.script_result_unknown_ids.is_empty();
        if repaired_anything {
            let unrecoverable_orphans: Vec<String> = report
                .unrecoverable_orphans
                .iter()
                .map(|p| sanitize_log_filename(&p.display().to_string()))
                .collect();
            let recovered_orphans: Vec<String> = report
                .recovered_orphans
                .iter()
                .map(|s| sanitize_log_filename(s))
                .collect();
            let pruned_duplicate_orphans: Vec<String> = report
                .pruned_duplicate_orphans
                .iter()
                .map(|s| sanitize_log_filename(s))
                .collect();
            tracing::info!(
                component = "admin",
                reset_jobs = report.reset_jobs,
                finalized_published_jobs = report.finalized_published_jobs,
                finalized_published_ids = ?report.finalized_published_ids,
                resumed_postproc_ids = ?report.resumed_postproc_ids,
                recovered_orphans = ?recovered_orphans,
                pruned_duplicate_orphans = ?pruned_duplicate_orphans,
                unrecoverable_orphans = ?unrecoverable_orphans,
                script_result_unknown_ids = ?report.script_result_unknown_ids,
                "Queue repair reconciled queue and orphan state"
            );
        } else {
            tracing::debug!(
                component = "admin",
                busy_jobs = busy.len(),
                "Queue repair found no discrepancies"
            );
        }
        self.notify_queue();
        Ok(report)
    }
}
