use super::ingest::{redact_braced_passwords, sanitize_log_filename};
use super::*;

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
        self.pool.upsert_server(server);
        self.provider_auth_paused.store(false, Ordering::SeqCst);
        *self.provider_limit_backoff_until.lock() = None;
        *self.last_provider_pause_key.lock() = None;
        self.recorded_provider_warnings.lock().clear();
        self.pp_provider_paused_jobs.lock().clear();
        self.deferred_jobs.lock().clear();
        self.deferred_job_rounds.lock().clear();
        self.notify_queue();
        let _ = self.persist_config();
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
        let dropped_du = {
            let mut guard = self.paused_direct_unpack_cache.lock();
            guard.remove(nzo_id).map(|mut st| {
                st.unpacker.detach_unpack_dir();
                st
            })
        };
        drop(dropped_du);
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
        let dropped_du = {
            let mut guard = self.paused_direct_unpack_cache.lock();
            guard.remove(nzo_id).map(|mut st| {
                st.unpacker.detach_unpack_dir();
                st
            })
        };
        drop(dropped_du);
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
        job.category = resolved.category;
        job.pp_level = resolved.pp_level;
        job.priority = resolved.priority;
        job.script = resolved.script;
        self.store.update_job(&job)?;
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
        let Some(mut job) = self.store.get_job(nzo_id)? else {
            return Ok(false);
        };
        let password_updated = password.is_some();
        if let Some(n) = name {
            job.name = n;
        }
        if let Some(p) = pp {
            job.pp_level = p;
        }
        if let Some(s) = script {
            job.script = s;
        }
        if let Some(pw) = password {
            job.password = Some(pw);
        }
        self.store.update_job(&job)?;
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
    pub fn delete_job_detailed(&self, nzo_id: &str, del_files: bool) -> Result<DeleteItemReport> {
        if self.active_postproc_ids.lock().contains(nzo_id) {
            let name = self
                .store
                .get_job(nzo_id)?
                .map(|j| j.name)
                .unwrap_or_default();
            tracing::warn!(
                component = "admin",
                nzo_id = %nzo_id,
                name = %sanitize_log_filename(&name),
                del_files,
                reason = "Post-processing is running; cancel it before deleting",
                "Refused to delete job while post-processing is active"
            );
            return Ok(DeleteItemReport {
                nzo_id: nzo_id.to_string(),
                name,
                record_removed: false,
                files_requested: del_files,
                files_deleted: false,
                target_path: None,
                file_error: Some(
                    "Post-processing is running; cancel it before deleting".to_string(),
                ),
            });
        }
        self.cancelled_jobs.lock().insert(nzo_id.to_string());
        self.abort_active_streams_for_job(nzo_id);
        self.deferred_jobs.lock().remove(nzo_id);
        self.deferred_job_rounds.lock().remove(nzo_id);
        self.pending_postproc.lock().remove(nzo_id);
        self.clear_clean_resume_cache_for_job(nzo_id);
        let Some(job) = self.store.get_job(nzo_id)? else {
            return Ok(DeleteItemReport {
                nzo_id: nzo_id.to_string(),
                name: String::new(),
                record_removed: false,
                files_requested: del_files,
                files_deleted: false,
                target_path: None,
                file_error: Some("Job not found in queue".to_string()),
            });
        };
        let existed = self.store.delete_job(nzo_id)?;
        let work_dir = job.work_dir.clone();
        let target_path = Some(work_dir.to_string_lossy().into_owned());
        let mut files_deleted = false;
        let mut file_error = None;

        if del_files {
            let cfg = self.config_snapshot();
            let deletable_roots = deletable_roots_for_config(&cfg);
            let canon_admin = canonical_or_normalized(&cfg.admin_dir);
            let canon_work = canonical_or_normalized(&work_dir);
            let is_protected =
                is_protected_root_dir(&canon_work, &cfg) || canon_work.starts_with(&canon_admin);
            if is_protected {
                file_error = Some("Refused to delete protected root or admin directory".into());
            } else if !work_dir.exists() {
                files_deleted = true;
            } else if self.is_dir_shared_with_other_records(&canon_work, nzo_id) {
                file_error = Some(format!(
                    "Refused to delete working directory '{}' because another job or history record still references it",
                    work_dir.display()
                ));
            } else if let Err(e) = assert_within_allowed_roots(&work_dir, &deletable_roots) {
                file_error = Some(format!("Path safety check failed: {e}"));
            } else {
                match std::fs::remove_dir_all(&work_dir) {
                    Ok(()) => files_deleted = true,
                    Err(e) => {
                        file_error = Some(format!(
                            "Failed to remove working directory '{}': {e}",
                            work_dir.display()
                        ));
                    }
                }
            }
            let _ = self.sweep_target_fs_staging_for_job(&cfg, nzo_id);
        }

        let safe_job_name = sanitize_log_filename(&job.name);
        if let Some(ref err) = file_error {
            let safe_err = sanitize_log_filename(err);
            if self.logging_runtime.lock().is_some() {
                tracing::warn!(
                    component = "queue",
                    nzo_id = %nzo_id,
                    name = %safe_job_name,
                    del_files,
                    "{safe_err}"
                );
            } else {
                self.record_log(0, "queue", &safe_err);
            }
        } else if self.logging_runtime.lock().is_some() {
            tracing::info!(
                component = "queue",
                nzo_id = %nzo_id,
                name = %safe_job_name,
                del_files,
                files_deleted,
                "Deleted job from queue"
            );
        } else {
            self.record_log(
                1,
                "queue",
                &format!("Deleted job '{safe_job_name}' (del_files={del_files})"),
            );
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
            return Ok(DeleteItemReport {
                nzo_id: nzo_id.to_string(),
                name: String::new(),
                record_removed: false,
                files_requested: del_files,
                files_deleted: false,
                target_path: None,
                file_error: Some("History entry not found".to_string()),
            });
        };
        let removed = self.store.delete_history_item(nzo_id)?;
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
        let mut files_deleted = false;
        let mut file_error = None;

        if del_files {
            let cfg = self.config_snapshot();
            let deletable_roots = deletable_roots_for_config(&cfg);
            let canon_admin = canonical_or_normalized(&cfg.admin_dir);
            match raw_target {
                None => {
                    files_deleted = true;
                }
                Some(ref p) => {
                    let canon_p = canonical_or_normalized(p);
                    let is_protected =
                        is_protected_root_dir(&canon_p, &cfg) || canon_p.starts_with(&canon_admin);
                    if is_protected {
                        file_error = Some(format!(
                            "Refused to delete protected root/category/admin directory '{}'",
                            p.display()
                        ));
                    } else if !p.exists() {
                        files_deleted = true;
                    } else if let Err(e) = assert_within_allowed_roots(p, &deletable_roots) {
                        file_error = Some(format!("Path safety check failed: {e}"));
                    } else if p.is_dir() {
                        // Refuse recursive removal if directory is shared with any other job/history entry
                        // OR does not correspond to a job-owned subdirectory (e.g. omit_subdir `*` category dir).
                        let shared_with_other =
                            self.is_dir_shared_with_other_records(&canon_p, nzo_id);
                        let job_owned_name =
                            is_job_owned_directory(&canon_p, &rec.name, nzo_id, &cfg);
                        if shared_with_other || !job_owned_name {
                            file_error = Some(format!(
                                "Refused to recursively delete shared or non-job-specific directory '{}'",
                                p.display()
                            ));
                        } else {
                            match std::fs::remove_dir_all(p) {
                                Ok(()) => files_deleted = true,
                                Err(e) => {
                                    file_error =
                                        Some(format!("Failed to delete '{}': {e}", p.display()));
                                }
                            }
                        }
                    } else {
                        match std::fs::remove_file(p) {
                            Ok(()) => files_deleted = true,
                            Err(e) => {
                                file_error =
                                    Some(format!("Failed to delete '{}': {e}", p.display()));
                            }
                        }
                    }
                }
            }
            let _ = self.sweep_target_fs_staging_for_job(&cfg, nzo_id);
        }

        if let Some(ref err) = file_error {
            let safe_err = sanitize_log_filename(err);
            if self.logging_runtime.lock().is_some() {
                tracing::warn!(
                    component = "history",
                    nzo_id = %nzo_id,
                    name = %sanitize_log_filename(&rec.name),
                    del_files,
                    "{safe_err}"
                );
            } else {
                self.record_log(0, "history", &safe_err);
            }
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
    fn is_dir_shared_with_other_records(&self, canon_dir: &Path, excluding_nzo_id: &str) -> bool {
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

    /// Test an NNTP provider configuration without mutating saved configuration.
    pub async fn test_server_connection(&self, candidate: &ServerConfig) -> ServerTestResult {
        let cfg = self.config_snapshot();
        let started = Instant::now();
        let timeout = Duration::from_secs(candidate.timeout_secs.clamp(2, 15));
        let mut test_cfg = candidate.clone();
        test_cfg.timeout_secs = timeout.as_secs();
        match tokio::time::timeout(
            timeout + Duration::from_secs(1),
            NntpConnection::connect(&test_cfg, &cfg.proxy),
        )
        .await
        {
            Ok(Ok(conn)) => {
                let latency_ms = started.elapsed().as_millis() as u64;
                conn.quit().await;
                self.record_log(
                    1,
                    "servers",
                    &format!(
                        "Connection test succeeded for '{}' ({}:{}) in {} ms",
                        test_cfg.name, test_cfg.host, test_cfg.port, latency_ms
                    ),
                );
                ServerTestResult {
                    ok: true,
                    category: "ok".into(),
                    message: format!(
                        "Connected to {}:{} ({}) in {} ms",
                        test_cfg.host,
                        test_cfg.port,
                        if test_cfg.ssl { "TLS" } else { "Plain" },
                        latency_ms
                    ),
                    latency_ms,
                }
            }
            Ok(Err(err)) => {
                let latency_ms = started.elapsed().as_millis() as u64;
                let msg = err.to_string();
                let lower = msg.to_ascii_lowercase();
                let category = match &err {
                    NntpError::AuthFailed(_) => "auth_failed",
                    NntpError::ConnectionLimit(_) => "connection_limit",
                    NntpError::TemporaryAuthUnavailable(_) | NntpError::ProviderDeferred(_) => {
                        "service_unavailable"
                    }
                    NntpError::QuotaExceeded(_) => "quota_exceeded",
                    NntpError::Tls(_) => "tls_error",
                    NntpError::Timeout => "timeout",
                    _ if lower.contains("tls")
                        || lower.contains("certificate")
                        || lower.contains("handshake")
                        || lower.contains("cert") =>
                    {
                        "tls_error"
                    }
                    _ if lower.contains("auth")
                        || lower.contains("481")
                        || lower.contains("482") =>
                    {
                        "auth_failed"
                    }
                    _ if lower.contains("timed out") || lower.contains("timeout") => "timeout",
                    _ => "connect_error",
                };
                self.record_log(
                    0,
                    "servers",
                    &format!(
                        "Connection test failed for '{}' ({}): {}",
                        test_cfg.name, category, msg
                    ),
                );
                ServerTestResult {
                    ok: false,
                    category: category.into(),
                    message: msg,
                    latency_ms,
                }
            }
            Err(_) => {
                let latency_ms = started.elapsed().as_millis() as u64;
                ServerTestResult {
                    ok: false,
                    category: "timeout".into(),
                    message: format!(
                        "Connection to {}:{} timed out after {}s",
                        test_cfg.host,
                        test_cfg.port,
                        timeout.as_secs()
                    ),
                    latency_ms,
                }
            }
        }
    }

    pub fn log_level(&self) -> u8 {
        if let Some(rt) = self.logging_runtime.lock().as_ref() {
            rt.level()
        } else {
            self.log_level.load(Ordering::Relaxed)
        }
    }

    pub fn set_log_level(&self, level: u8) {
        let clamped = level.min(3);
        self.log_level.store(clamped, Ordering::Relaxed);
        self.update_config(|c| {
            c.logging.log_level = clamped;
        });
        if let Some(rt) = self.logging_runtime.lock().clone() {
            rt.set_level(clamped);
        }
        self.record_log(
            1,
            "logging",
            &format!("Runtime log level changed to {}", log_level_name(clamped)),
        );
    }

    pub fn query_logs(&self, query: &LogQuery) -> Vec<RuntimeLogEntry> {
        if let Some(rt) = self.logging_runtime.lock().clone() {
            rt.query_logs(query)
        } else {
            self.local_logs.lock().query(query)
        }
    }

    pub fn recent_logs(&self, min_level: u8, limit: usize) -> Vec<RuntimeLogEntry> {
        self.query_logs(&LogQuery {
            max_level: min_level,
            limit: limit.clamp(1, 500),
            ..Default::default()
        })
    }

    /// List orphan folders inside `download_dir` not owned by any active or retryable `Failed` job.
    pub fn list_orphans(&self) -> Result<Vec<OrphanFolderInfo>> {
        let cfg = self.config_snapshot();
        let orphan_paths = self.store.find_orphan_dirs(&cfg.download_dir)?;
        let mut out = Vec::with_capacity(orphan_paths.len());
        for path in orphan_paths {
            let name = path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            let mut size_bytes = 0u64;
            let mut file_count = 0usize;
            let mut has_nzb = false;
            if let Ok(rd) = std::fs::read_dir(&path) {
                for sub in rd.flatten() {
                    let sp = sub.path();
                    if sp.is_file() {
                        file_count += 1;
                        size_bytes =
                            size_bytes.saturating_add(sub.metadata().map(|m| m.len()).unwrap_or(0));
                        let fname = sub.file_name().to_string_lossy().to_ascii_lowercase();
                        if fname.ends_with(".nzb") {
                            has_nzb = true;
                        }
                    }
                }
            }
            out.push(OrphanFolderInfo {
                folder: name,
                path: path.to_string_lossy().into_owned(),
                size_bytes,
                file_count,
                has_nzb,
            });
        }
        out.sort_by(|a, b| a.folder.cmp(&b.folder));
        Ok(out)
    }

    /// Execute an explicit user action (`"delete"` or `"add"`) on a named orphan folder in `download_dir`.
    pub async fn handle_orphan(&self, folder: &str, action: &str) -> Result<OrphanActionResult> {
        let cleaned = folder.trim();
        if cleaned.is_empty()
            || cleaned.contains('/')
            || cleaned.contains('\\')
            || cleaned == "."
            || cleaned == ".."
        {
            return Ok(OrphanActionResult {
                folder: folder.to_string(),
                action: action.to_string(),
                ok: false,
                nzo_id: None,
                message: "Invalid orphan folder name".into(),
            });
        }
        let cfg = self.config_snapshot();
        let target = cfg.download_dir.join(cleaned);
        if !target.exists() || !target.is_dir() {
            return Ok(OrphanActionResult {
                folder: cleaned.to_string(),
                action: action.to_string(),
                ok: false,
                nzo_id: None,
                message: "Orphan folder does not exist".into(),
            });
        }
        if self.store.is_work_dir_owned(&target, None)? {
            return Ok(OrphanActionResult {
                folder: cleaned.to_string(),
                action: action.to_string(),
                ok: false,
                nzo_id: None,
                message: "Folder belongs to an existing job".into(),
            });
        }
        assert_within_allowed_roots(&target, &cfg.effective_root_dirs())?;

        let safe_cleaned = sanitize_log_filename(cleaned);
        match action {
            "delete" => {
                std::fs::remove_dir_all(&target)?;
                self.record_log(
                    1,
                    "orphans",
                    &format!("Deleted orphan folder '{safe_cleaned}'"),
                );
                Ok(OrphanActionResult {
                    folder: cleaned.to_string(),
                    action: "delete".into(),
                    ok: true,
                    nzo_id: None,
                    message: format!("Deleted orphan folder '{cleaned}'"),
                })
            }
            "add" => {
                let mut nzb_candidates: Vec<PathBuf> = std::fs::read_dir(&target)?
                    .flatten()
                    .map(|e| e.path())
                    .filter(|sp| {
                        sp.is_file()
                            && sp
                                .extension()
                                .and_then(|e| e.to_str())
                                .is_some_and(|e| e.eq_ignore_ascii_case("nzb"))
                    })
                    .collect();
                nzb_candidates.sort();
                // Deterministically prefer a user-named `.nzb` over internal `__nzbrush_job.nzb`.
                let found_nzb = nzb_candidates
                    .iter()
                    .find(|p| {
                        p.file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|n| !nzbrush_core::nzb::is_internal_saved_nzb_filename(n))
                    })
                    .cloned()
                    .or_else(|| nzb_candidates.into_iter().next());
                let Some(nzb_path) = found_nzb else {
                    return Ok(OrphanActionResult {
                        folder: cleaned.to_string(),
                        action: "add".into(),
                        ok: false,
                        nzo_id: None,
                        message: "No .nzb file found inside orphan folder".into(),
                    });
                };
                let bytes = std::fs::read(&nzb_path)?;
                let fname = nzb_path
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| format!("{cleaned}.nzb"));
                let (resolved_name, resolved_orig_filename) =
                    match parse_nzb(&bytes, cfg.allow_incomplete_nzb) {
                        Ok(report) => {
                            let resolved = self.store.resolve_orphan_metadata(
                                &target,
                                &nzb_path,
                                &report.document,
                            )?;
                            (resolved.name, resolved.original_filename)
                        }
                        Err(_) => (cleaned.to_string(), Some(fname.clone())),
                    };
                let opts = AddJobOptions {
                    name: Some(resolved_name),
                    source_kind: "orphan".into(),
                    source_origin: nzb_path.to_string_lossy().into_owned(),
                    original_filename: resolved_orig_filename,
                    ..Default::default()
                };
                // Always pass the actual on-disk filename (`fname`, e.g. `__nzbrush_job.nzb`)
                // to `add_nzb_bytes` so plain XML bytes are never misrouted through gzip/bzip2/zip
                // container decompression when the original upload had a `.gz`/`.bz2`/`.zip` suffix.
                let outcome = self.add_nzb_bytes(&fname, &bytes, opts).await?;
                if outcome.accepted {
                    let first_id = outcome.nzo_ids.first().cloned();
                    self.record_log(
                        1,
                        "orphans",
                        &format!("Re-added orphan folder '{safe_cleaned}' as {:?}", first_id),
                    );
                    Ok(OrphanActionResult {
                        folder: cleaned.to_string(),
                        action: "add".into(),
                        ok: true,
                        nzo_id: first_id,
                        message: format!("Re-queued orphan folder '{cleaned}'"),
                    })
                } else {
                    Ok(OrphanActionResult {
                        folder: cleaned.to_string(),
                        action: "add".into(),
                        ok: false,
                        nzo_id: None,
                        message: outcome
                            .rejected_reason
                            .unwrap_or_else(|| "Rejected while re-adding orphan NZB".into()),
                    })
                }
            }
            _ => Ok(OrphanActionResult {
                folder: cleaned.to_string(),
                action: action.to_string(),
                ok: false,
                nzo_id: None,
                message: format!("Unsupported orphan action '{action}'"),
            }),
        }
    }

    /// Explicitly run a bounded sequential write+read benchmark (8 MiB) on `download` or `complete` directory.
    pub fn benchmark_directory(&self, target: &str) -> Result<DirBenchmarkResult> {
        let cfg = self.config_snapshot();
        let (canonical_target, dir) = match target {
            "complete" => ("complete", cfg.complete_dir.clone()),
            _ => ("download", cfg.download_dir.clone()),
        };
        std::fs::create_dir_all(&dir)?;
        let sample_bytes = 8 * 1024 * 1024usize;
        let tmp_path = dir.join(format!(
            ".nzbrush_bench_{}_{}.tmp",
            std::process::id(),
            Timestamp::now().as_millisecond()
        ));
        let buf = vec![0xA5u8; 256 * 1024];
        let write_start = Instant::now();
        {
            use std::io::Write;
            let mut f = std::fs::File::create(&tmp_path)?;
            let mut remaining = sample_bytes;
            while remaining > 0 {
                let n = remaining.min(buf.len());
                f.write_all(&buf[..n])?;
                remaining -= n;
            }
            f.sync_all()?;
        }
        let write_secs = write_start.elapsed().as_secs_f64().max(0.0001);

        let read_start = Instant::now();
        {
            use std::io::Read;
            let mut f = std::fs::File::open(&tmp_path)?;
            let mut rbuf = vec![0u8; 256 * 1024];
            let mut total_read = 0usize;
            loop {
                let n = f.read(&mut rbuf)?;
                if n == 0 {
                    break;
                }
                total_read += n;
            }
            std::hint::black_box(total_read);
        }
        let read_secs = read_start.elapsed().as_secs_f64().max(0.0001);
        let _ = std::fs::remove_file(&tmp_path);

        let mb = sample_bytes as f64 / (1024.0 * 1024.0);
        let res = DirBenchmarkResult {
            target: canonical_target.to_string(),
            path: dir.to_string_lossy().into_owned(),
            write_mb_s: ((mb / write_secs) * 10.0).round() / 10.0,
            read_mb_s: ((mb / read_secs) * 10.0).round() / 10.0,
            sample_bytes,
            measured_at: Timestamp::now().as_second(),
        };
        if canonical_target == "complete" {
            *self.complete_dir_bench.lock() = Some(res.clone());
        } else {
            *self.download_dir_bench.lock() = Some(res.clone());
        }
        self.record_log(
            1,
            "diagnostics",
            &format!(
                "Directory benchmark ({canonical_target}): write {:.1} MiB/s, read {:.1} MiB/s",
                res.write_mb_s, res.read_mb_s
            ),
        );
        Ok(res)
    }

    pub fn last_benchmarks(&self) -> (Option<DirBenchmarkResult>, Option<DirBenchmarkResult>) {
        (
            self.download_dir_bench.lock().clone(),
            self.complete_dir_bench.lock().clone(),
        )
    }

    /// Preview RSS rule evaluation against live fetched feed items without enqueueing anything.
    pub async fn preview_rss_feed(&self, feed: &RssFeedConfig) -> Result<RssPreviewReport> {
        let cfg = self.config_snapshot();
        let (entries, url_errors) = fetch_rss_feed_detailed(&cfg, feed).await;
        let existing = self.store.list_rss_items(&feed.name)?;
        let is_first_poll = existing.is_empty();
        let existing_by_guid: HashMap<String, String> = existing
            .iter()
            .map(|i| (i.guid.clone(), i.status.clone()))
            .collect();
        let existing_by_url: HashMap<String, String> = existing
            .iter()
            .map(|i| (i.url.clone(), i.status.clone()))
            .collect();
        let now = Timestamp::now().as_second();

        let mut items = Vec::with_capacity(entries.len());
        for entry in entries {
            let prev_status = existing_by_guid
                .get(&entry.guid)
                .or_else(|| existing_by_url.get(&entry.url))
                .cloned();
            let eval = if feed.is_cart && feed.filters.is_empty() {
                crate::rss::RssEvalOutcome {
                    accepted: true,
                    matched_rule_index: None,
                    category: None,
                    pp: None,
                    script: None,
                    priority: None,
                    warnings: Vec::new(),
                }
            } else {
                evaluate_rss_rules(&entry, &feed.filters, now)
            };
            let decision = if prev_status.as_deref() == Some("downloaded") && !feed.allow_duplicates
            {
                "downloaded"
            } else if prev_status.is_some() && !feed.allow_duplicates {
                "seen"
            } else if is_first_poll && !feed.is_cart {
                if eval.accepted {
                    "initial_skip_matched"
                } else {
                    "initial_skip_rejected"
                }
            } else if eval.accepted {
                "matched"
            } else {
                "rejected"
            };
            let resolved = resolve_category(
                &cfg,
                &CategoryInputs {
                    rss_rule_cat: eval.category.as_deref(),
                    rss_feed_cat: feed.category.as_deref(),
                    rss_entry_cat: (!entry.category.trim().is_empty())
                        .then_some(entry.category.as_str()),
                    ..Default::default()
                },
                eval.pp.or(feed.pp),
                eval.priority.or(feed.priority),
                eval.script.as_deref().or(feed.script.as_deref()),
            );
            let (effective_category, effective_priority, effective_pp, effective_script) =
                if resolved.matched_source != "default" {
                    (
                        Some(resolved.category),
                        Some(resolved.priority.label().to_string()),
                        Some(resolved.pp_level.as_i32()),
                        (!resolved.script.is_empty()).then_some(resolved.script),
                    )
                } else {
                    (
                        None,
                        eval.priority
                            .or(feed.priority)
                            .map(|p| p.label().to_string()),
                        eval.pp.or(feed.pp).map(|p| p.as_i32()),
                        eval.script.or_else(|| feed.script.clone()),
                    )
                };
            items.push(RssPreviewItem {
                guid: entry.guid,
                title: entry.title,
                size_bytes: entry.size_bytes,
                category: entry.category,
                pub_date: entry.pub_date,
                decision: decision.to_string(),
                matched_rule_index: eval.matched_rule_index,
                effective_category,
                effective_priority,
                effective_pp,
                effective_script,
                warnings: eval.warnings,
            });
        }

        Ok(RssPreviewReport {
            feed_name: feed.name.clone(),
            is_first_poll,
            items,
            url_errors,
        })
    }

    /// Poll a single named RSS feed (optionally forcing download of matched items).
    pub async fn poll_single_rss_feed(
        &self,
        feed_name: &str,
        force_download: bool,
    ) -> Result<RssPollReport> {
        let cfg = self.config_snapshot();
        let Some(feed) = cfg
            .rss_feeds
            .iter()
            .find(|f| f.name.eq_ignore_ascii_case(feed_name))
            .cloned()
        else {
            return Err(NzbError::Config(format!(
                "RSS feed '{feed_name}' not found"
            )));
        };
        self.poll_rss_feeds_list(&cfg, &[feed], force_download)
            .await
    }

    /// Clear stored downloaded/seen markers for an RSS feed so entries can be re-evaluated.
    pub fn clear_rss_feed_history(&self, feed_name: &str) -> Result<usize> {
        let prev = self.store.list_rss_items(feed_name)?.len();
        self.store.clear_rss_items(feed_name)?;
        self.record_log(
            1,
            "rss",
            &format!("Cleared {prev} stored RSS item marker(s) for feed '{feed_name}'"),
        );
        Ok(prev)
    }

    /// Dispatch a test notification against a saved or draft channel without mutating config.
    pub async fn test_notification(
        &self,
        channel: &NotificationChannel,
    ) -> NotificationDeliveryRecord {
        let mut cfg = self.config_snapshot();
        let mut test_ch = channel.clone();
        test_ch.enabled = true;
        test_ch.events = Vec::new();
        test_ch.categories = Vec::new();
        cfg.notifications = vec![test_ch];
        let before = self.notifier.records().len();
        self.notifier
            .deliver(
                &cfg,
                NotifyEvent::Other,
                "NZBrush Test Notification",
                &format!("Test message for channel '{}'", channel.name),
                None,
                None,
            )
            .await;
        let records = self.notifier.records();
        records
            .get(before)
            .cloned()
            .unwrap_or(NotificationDeliveryRecord {
                event: NotifyEvent::Other,
                channel: channel.name.clone(),
                category: "*".into(),
                nzo_id: None,
                title: "NZBrush Test Notification".into(),
                message: "Test notification completed".into(),
                success: false,
                error: Some("No delivery record produced".into()),
                timestamp: Timestamp::now().as_second(),
            })
    }

    /// Explain effective proxy routing for HTTP subsystems and NNTP using real routing logic.
    pub fn explain_proxy_routes(
        &self,
        target_url: &str,
        nntp_host: &str,
        nntp_port: u16,
    ) -> serde_json::Value {
        let cfg = self.config_snapshot();
        let http_route = explain_http_proxy_route(&cfg.proxy, target_url);
        let nntp_bypassed = !nntp_host.is_empty() && is_no_proxy(nntp_host, &cfg.proxy.no_proxy);
        let nntp_route = if nntp_bypassed {
            serde_json::json!({
                "target": format!("{nntp_host}:{nntp_port}"),
                "mode": "direct",
                "proxy_url": serde_json::Value::Null,
                "bypassed": true,
                "reason": "Matched configured no_proxy bypass rule"
            })
        } else if let Some(socks) = cfg
            .proxy
            .socks5_url
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            serde_json::json!({
                "target": format!("{nntp_host}:{nntp_port}"),
                "mode": "socks5",
                "proxy_url": redact_url_secrets(socks),
                "bypassed": false,
                "reason": "Explicit SOCKS5 proxy (remote DNS)"
            })
        } else if cfg.proxy.nntp_over_http_connect {
            let hp = cfg
                .proxy
                .https_proxy
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| {
                    cfg.proxy
                        .http_proxy
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                });
            if let Some(pu) = hp {
                serde_json::json!({
                    "target": format!("{nntp_host}:{nntp_port}"),
                    "mode": "http_connect",
                    "proxy_url": redact_url_secrets(pu),
                    "bypassed": false,
                    "reason": "nntp_over_http_connect enabled via HTTP/HTTPS proxy"
                })
            } else {
                serde_json::json!({
                    "target": format!("{nntp_host}:{nntp_port}"),
                    "mode": "direct",
                    "proxy_url": serde_json::Value::Null,
                    "bypassed": false,
                    "reason": "nntp_over_http_connect enabled but no HTTP/HTTPS proxy URL configured"
                })
            }
        } else {
            serde_json::json!({
                "target": format!("{nntp_host}:{nntp_port}"),
                "mode": "direct",
                "proxy_url": serde_json::Value::Null,
                "bypassed": false,
                "reason": "Direct NNTP TCP/TLS (SOCKS5 unset and nntp_over_http_connect disabled)"
            })
        };

        serde_json::json!({
            "saved_rules": {
                "socks5_url": cfg.proxy.socks5_url.as_deref().map(redact_url_secrets),
                "http_proxy": cfg.proxy.http_proxy.as_deref().map(redact_url_secrets),
                "https_proxy": cfg.proxy.https_proxy.as_deref().map(redact_url_secrets),
                "no_proxy": cfg.proxy.no_proxy,
                "nntp_over_http_connect": cfg.proxy.nntp_over_http_connect,
            },
            "routes": {
                "nntp": nntp_route,
                "nzb_fetch": http_route,
                "rss": http_route,
                "indexers": http_route,
            }
        })
    }

    /// Test an indexer configuration without mutating saved config.
    pub async fn test_indexer_config(
        &self,
        idx: &IndexerConfig,
    ) -> std::result::Result<(usize, u64), String> {
        let cfg = self.config_snapshot();
        test_indexer(&cfg, idx).await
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

    pub fn upsert_rss_feed(&self, feed: RssFeedConfig) {
        self.update_config(|cfg| {
            if let Some(existing) = cfg
                .rss_feeds
                .iter_mut()
                .find(|f| f.name.eq_ignore_ascii_case(&feed.name))
            {
                *existing = feed;
            } else {
                cfg.rss_feeds.push(feed);
            }
        });
    }

    pub fn remove_rss_feed(&self, name: &str) -> bool {
        let mut removed = false;
        self.update_config(|cfg| {
            let before = cfg.rss_feeds.len();
            cfg.rss_feeds.retain(|f| !f.name.eq_ignore_ascii_case(name));
            removed = cfg.rss_feeds.len() != before;
        });
        removed
    }

    pub fn upsert_indexer(&self, idx: IndexerConfig) {
        self.update_config(|cfg| {
            if let Some(existing) = cfg
                .indexers
                .iter_mut()
                .find(|i| i.name.eq_ignore_ascii_case(&idx.name))
            {
                *existing = idx;
            } else {
                cfg.indexers.push(idx);
            }
        });
    }

    pub fn remove_indexer(&self, name: &str) -> bool {
        let mut removed = false;
        self.update_config(|cfg| {
            let before = cfg.indexers.len();
            cfg.indexers.retain(|i| !i.name.eq_ignore_ascii_case(name));
            removed = cfg.indexers.len() != before;
        });
        removed
    }

    pub fn delete_job_file(&self, nzo_id: &str, file_index: usize) -> Result<bool> {
        self.clean_resume_cache
            .lock()
            .remove(&(nzo_id.to_string(), file_index));
        self.clean_par2_cache.lock().remove(nzo_id);
        let dropped_du = {
            let mut guard = self.paused_direct_unpack_cache.lock();
            guard.remove(nzo_id).map(|mut st| {
                st.unpacker.detach_unpack_dir();
                st
            })
        };
        drop(dropped_du);
        let files = self.store.get_job_files(nzo_id)?;
        if let Some(f) = files.into_iter().find(|f| f.file_index == file_index) {
            self.store.mark_job_file_deleted(nzo_id, file_index)?;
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
        let mut jobs = self.store.list_active_jobs()?;
        let Some(cur_pos) = jobs.iter().position(|j| j.nzo_id == nzo_id) else {
            return Ok(false);
        };
        let item = jobs.remove(cur_pos);
        let insert_at = target_index.min(jobs.len());
        jobs.insert(insert_at, item);
        for (idx, mut j) in jobs.into_iter().enumerate() {
            j.queue_order = (idx + 1) as i64;
            self.store.update_job(&j)?;
        }
        self.notify_queue();
        Ok(true)
    }

    /// Reorder job in queue accepting EITHER a numeric 0-based target index OR another `nzo_id`.
    /// Returns `Ok(Some((new_position, priority_i32)))` when moved, or `Ok(None)` if not found.
    pub fn switch_job_by_target(&self, nzo_id: &str, target: &str) -> Result<Option<(usize, i32)>> {
        let mut jobs = self.store.list_active_jobs()?;
        let Some(cur_pos) = jobs.iter().position(|j| j.nzo_id == nzo_id) else {
            return Ok(None);
        };
        let target_index = if let Ok(idx) = target.trim().parse::<usize>() {
            idx
        } else if let Some(other_pos) = jobs.iter().position(|j| j.nzo_id == target.trim()) {
            other_pos
        } else {
            return Ok(None);
        };
        let item = jobs.remove(cur_pos);
        let prio = item.priority.as_i32();
        let insert_at = target_index.min(jobs.len());
        jobs.insert(insert_at, item);
        for (idx, mut j) in jobs.into_iter().enumerate() {
            j.queue_order = (idx + 1) as i64;
            self.store.update_job(&j)?;
        }
        self.notify_queue();
        Ok(Some((insert_at, prio)))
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
        let gate = self.retry_gate.lock();
        if gate.contains(nzo_id) {
            let reason = "A retry of this job is already starting";
            tracing::warn!(
                component = "admin",
                nzo_id = %nzo_id,
                reason,
                "Retry refused"
            );
            return Ok(RetryOutcome::Refused(reason.into()));
        }
        if let Some(job) = self.store.get_job(nzo_id)? {
            return match job.status {
                JobStatus::Failed => self.retry_failed_job(&job, supplemental_nzb, new_password),
                JobStatus::Queued | JobStatus::Paused => {
                    self.retry_in_place(nzo_id, supplemental_nzb, new_password)
                }
                _ => {
                    let reason = format!("Job is {}, not a failed attempt", job.status.as_str());
                    tracing::warn!(
                        component = "admin",
                        nzo_id = %nzo_id,
                        status = %job.status.as_str(),
                        reason = %reason,
                        "Retry refused"
                    );
                    Ok(RetryOutcome::Refused(reason))
                }
            };
        }
        self.retry_missing_job_fallback(nzo_id, new_password)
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
        let _gate = {
            let mut gate = self.retry_gate.lock();
            if !gate.insert(nzo_id.to_string()) {
                let reason = "A retry of this job is already starting";
                tracing::warn!(
                    component = "admin",
                    nzo_id = %nzo_id,
                    reason,
                    "Retry refused"
                );
                return Ok(RetryOutcome::Refused(reason.into()));
            }
            RetryGateGuard {
                gate: &self.retry_gate,
                nzo_id,
            }
        };
        if let Some(job) = self.store.get_job(nzo_id)? {
            return match job.status {
                JobStatus::Failed => self.retry_failed_job(&job, supplemental_nzb, new_password),
                JobStatus::Queued | JobStatus::Paused => {
                    self.retry_in_place_async(nzo_id, supplemental_nzb, new_password)
                        .await
                }
                _ => {
                    let reason = format!("Job is {}, not a failed attempt", job.status.as_str());
                    tracing::warn!(
                        component = "admin",
                        nzo_id = %nzo_id,
                        status = %job.status.as_str(),
                        reason = %reason,
                        "Retry refused"
                    );
                    Ok(RetryOutcome::Refused(reason))
                }
            };
        }
        self.retry_missing_job_fallback(nzo_id, new_password)
    }

    fn retry_missing_job_fallback(
        self: &Arc<Self>,
        nzo_id: &str,
        new_password: Option<String>,
    ) -> Result<RetryOutcome> {
        if let Some(source) = self.store.retry_source(nzo_id)? {
            let has_new_password = new_password.is_some();
            let safe_url = redact_url_secrets(&source.raw_url);
            let mut opts: AddJobOptions =
                serde_json::from_str(&source.opts_json).unwrap_or_default();
            if new_password.is_some() {
                opts.password = new_password;
            }
            let new_id = self.enqueue_add_url_async(source.raw_url, opts)?;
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

    fn retry_failed_job(
        &self,
        job: &JobRecord,
        supplemental_nzb: Option<&[u8]>,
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
        // Validate a supplemental NZB before anything changes.
        let parsed = match supplemental_nzb {
            Some(raw) => {
                let allow_inc = self.config.lock().allow_incomplete_nzb;
                Some(parse_nzb(raw, allow_inc).inspect_err(|e| {
                    tracing::warn!(
                        component = "admin",
                        nzo_id = %old_id,
                        error = %e,
                        "Retry failed: invalid supplemental NZB"
                    );
                })?)
            }
            None => None,
        };
        self.pending_postproc.lock().remove(old_id);
        self.clear_clean_resume_cache_for_job(old_id);
        let _ = self.store.clear_postproc_checkpoint(old_id);
        let new_id = format!("NZBrush_nzo_{}", uuid::Uuid::new_v4().simple());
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
        self.paused_jobs.lock().remove(old_id);
        self.deferred_jobs.lock().remove(old_id);
        self.deferred_job_rounds.lock().remove(old_id);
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
            Some(parsed) => {
                self.store.merge_retry_nzb(&new_id, &parsed.document)?;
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
        self.notify_queue();
        Ok(RetryOutcome::Started(new_id))
    }

    /// Resume a job that never left the queue (e.g. paused for a password) under its own ID.
    fn retry_in_place(
        &self,
        nzo_id: &str,
        supplemental_nzb: Option<&[u8]>,
        new_password: Option<String>,
    ) -> Result<RetryOutcome> {
        let resume_in_postproc = if supplemental_nzb.is_none() {
            match self.store.get_job(nzo_id)? {
                Some(job) if job.status == JobStatus::Paused && !job.published => {
                    self.can_resume_in_postproc(&job)?
                }
                _ => false,
            }
        } else {
            false
        };
        self.apply_retry_in_place(nzo_id, supplemental_nzb, new_password, resume_in_postproc)
    }

    async fn retry_in_place_async(
        &self,
        nzo_id: &str,
        supplemental_nzb: Option<&[u8]>,
        new_password: Option<String>,
    ) -> Result<RetryOutcome> {
        let resume_in_postproc = if supplemental_nzb.is_none() {
            match self.store.get_job(nzo_id)? {
                Some(job) if job.status == JobStatus::Paused && !job.published => {
                    self.can_resume_in_postproc_async(&job).await?
                }
                _ => false,
            }
        } else {
            false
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
        supplemental_nzb: Option<&[u8]>,
        new_password: Option<String>,
        resume_in_postproc: bool,
    ) -> Result<RetryOutcome> {
        let has_supplemental_nzb = supplemental_nzb.is_some();
        let has_new_password = new_password.is_some();
        if self.active_download_ids.lock().contains(nzo_id)
            || self.active_postproc_ids.lock().contains(nzo_id)
        {
            let reason = "Job is currently active and cannot be retried in place";
            tracing::warn!(
                component = "admin",
                nzo_id = %nzo_id,
                reason,
                "Retry refused"
            );
            return Ok(RetryOutcome::Refused(reason.into()));
        }

        if let Some(raw) = supplemental_nzb {
            let allow_inc = self.config.lock().allow_incomplete_nzb;
            let parsed = parse_nzb(raw, allow_inc).inspect_err(|e| {
                tracing::warn!(
                    component = "admin",
                    nzo_id = %nzo_id,
                    error = %e,
                    "In-place retry failed: invalid supplemental NZB"
                );
            })?;
            match self.store.merge_retry_nzb_in_place_tx(
                nzo_id,
                &parsed.document,
                new_password.as_deref(),
            )? {
                Ok(_) => {}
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
        self.pending_postproc.lock().remove(nzo_id);
        self.clear_clean_resume_cache_for_job(nzo_id);
        self.queue_was_active.store(true, Ordering::SeqCst);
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
                .and_then(|s| serde_json::from_str(&s.opts_json).ok());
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
        let opts = AddJobOptions {
            name: Some(hist.name.clone()).filter(|n| !n.starts_with("Trying to fetch NZB from ")),
            category: Some(hist.category.clone()).filter(|c| !c.is_empty()),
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
            password,
            failure_url: hist.failure_url.clone(),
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

    pub(super) fn sweep_target_fs_staging_for_job(&self, cfg: &Config, nzo_id: &str) -> usize {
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

    pub fn queue_repair(&self) -> Result<QueueRepairReport> {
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
