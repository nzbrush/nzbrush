mod backup_names;
mod sources;
mod url_fetch;

use super::*;

struct WatchContainerIngestOutcome {
    enqueued_ids: Vec<String>,
    completed_entry_indices: HashSet<usize>,
    transient_errors: Vec<(String, NzbError)>,
    permanent_errors: Vec<(String, String)>,
    last_rejection: Option<String>,
}

struct DupAudit {
    action: DupAction,
    matched_existing: String,
    reason: String,
}

impl DupAudit {
    fn log_ignored(ph_nzo_id: &str, safe_name: &str, matched_existing: &str, reason: &str) {
        tracing::warn!(
            component = "ingest",
            nzo_id = ph_nzo_id,
            name = %safe_name,
            dup_type = classify_dup_type(reason),
            action = "ignore",
            matched_existing = %matched_existing,
            reason = %sanitize_log_filename(reason),
            "Duplicate NZB ignored"
        );
    }

    fn log_handled(self, nzo_id: &str, safe_job_name: &str) {
        let dup_type = classify_dup_type(&self.reason);
        let action_label = dup_action_label(self.action);
        let safe_reason = sanitize_log_filename(&self.reason);
        if self.action == DupAction::Fail {
            tracing::warn!(
                component = "ingest",
                nzo_id = %nzo_id,
                name = %safe_job_name,
                dup_type,
                action = action_label,
                matched_existing = %self.matched_existing,
                reason = %safe_reason,
                "Duplicate NZB rejected as failed"
            );
        } else {
            tracing::info!(
                component = "ingest",
                nzo_id = %nzo_id,
                name = %safe_job_name,
                dup_type,
                action = action_label,
                matched_existing = %self.matched_existing,
                reason = %safe_reason,
                "Duplicate NZB handled"
            );
        }
    }
}

impl NzbEngine {
    fn rerun_conflict() -> AddJobOutcome {
        AddJobOutcome {
            pre_queue_block: None,
            accepted: false,
            nzo_ids: vec![],
            warnings: vec![],
            rejected_reason: Some("NZB already queued or history entry no longer available".into()),
        }
    }

    /// Strip a trailing `.nzb` extension case-insensitively.
    fn strip_nzb_ext(s: &str) -> &str {
        let bytes = s.as_bytes();
        if bytes.len() >= 4 && bytes[bytes.len() - 4..].eq_ignore_ascii_case(b".nzb") {
            &s[..bytes.len() - 4]
        } else {
            s
        }
    }
    fn extract_and_log_container_entries<F>(
        filename: &str,
        raw_len: usize,
        source_kind: &str,
        extractor: F,
    ) -> Result<Vec<nzbrush_core::nzb::ExtractedNzbEntry>>
    where
        F: FnOnce() -> Result<Vec<nzbrush_core::nzb::ExtractedNzbEntry>>,
    {
        let entries = extractor().inspect_err(|e| {
            tracing::warn!(
                component = "ingest",
                filename = %sanitize_log_filename(filename),
                raw_bytes = raw_len,
                source_kind = if source_kind.is_empty() { "upload" } else { source_kind },
                error = %sanitize_log_filename(&e.to_string()),
                "Failed extracting NZB from input/container"
            );
        })?;
        if entries.len() != 1 || entries.first().is_some_and(|e| e.name != filename) {
            let extracted_names: Vec<String> = entries
                .iter()
                .take(20)
                .map(|e| sanitize_log_filename(&e.name))
                .collect();
            tracing::debug!(
                component = "ingest",
                container = %sanitize_log_filename(filename),
                raw_bytes = raw_len,
                extracted_count = entries.len(),
                extracted_names = ?extracted_names,
                "Extracted NZB entries from container"
            );
        }
        Ok(entries)
    }

    /// Add one or more NZBs from raw bytes (raw `.nzb` or compressed container `.gz/.bz2/.zip/.rar/.7z`).
    pub async fn add_nzb_bytes(
        &self,
        filename: &str,
        raw: &[u8],
        opts: AddJobOptions,
    ) -> Result<AddJobOutcome> {
        let entries = Self::extract_and_log_container_entries(
            filename,
            raw.len(),
            &opts.source_kind,
            || extract_nzbs_from_container(filename, raw),
        )?;
        self.ingest_extracted_nzb_entries(entries, opts).await
    }

    /// Watch-folder variant of [`Self::add_nzb_bytes`] that tracks per-entry outcomes so partial
    /// transient failures or mid-container crashes inside multi-NZB containers retain progress and
    /// skip already-handled entries on retry instead of deleting the container or duplicating sibling jobs.
    async fn add_nzb_bytes_for_watch<F, Fut>(
        &self,
        filename: &str,
        raw: Vec<u8>,
        opts: AddJobOptions,
        skip_entry_indices: &HashSet<usize>,
        notices: &mut Vec<Notice>,
        mut on_entry_progress: F,
    ) -> Result<WatchContainerIngestOutcome>
    where
        F: FnMut(&HashSet<usize>, bool) -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        let name = filename.to_owned();
        let kind = opts.source_kind.clone();
        let entries = tokio::task::spawn_blocking(move || {
            Self::extract_and_log_container_entries(&name, raw.len(), &kind, || {
                extract_nzbs_from_container_owned(&name, raw)
            })
        })
        .await
        .map_err(|_| NzbError::Storage("Watch extraction worker stopped".into()))??;

        let is_multi_entry = entries.len() > 1;
        let mut outcome = WatchContainerIngestOutcome {
            enqueued_ids: Vec::new(),
            completed_entry_indices: skip_entry_indices.clone(),
            transient_errors: Vec::new(),
            permanent_errors: Vec::new(),
            last_rejection: None,
        };

        for (entry_idx, entry) in entries.into_iter().enumerate() {
            if skip_entry_indices.contains(&entry_idx) {
                continue;
            }
            let mut single_opts = opts.clone();
            if single_opts.original_filename.is_none() {
                single_opts.original_filename = Some(entry.name.clone());
            }
            match self
                .ingest_single_nzb_inner(
                    &entry.name,
                    &entry.bytes,
                    single_opts,
                    None,
                    None,
                    Some(notices),
                )
                .await
            {
                Ok(out) => {
                    outcome.enqueued_ids.extend(out.nzo_ids);
                    outcome.completed_entry_indices.insert(entry_idx);
                    if let Some(rej) = out.rejected_reason {
                        outcome.last_rejection = Some(rej);
                    }
                    if is_multi_entry {
                        on_entry_progress(
                            &outcome.completed_entry_indices,
                            !outcome.enqueued_ids.is_empty(),
                        )
                        .await;
                    }
                }
                Err(e) => {
                    let safe_entry = sanitize_log_filename(&entry.name);
                    let safe_err = sanitize_log_filename(&e.to_string());
                    tracing::warn!(
                        component = "ingest",
                        entry = %safe_entry,
                        error = %safe_err,
                        "Failed ingesting NZB entry from watch container"
                    );
                    if sources::is_permanent_watch_ingest_error(&e) {
                        outcome.completed_entry_indices.insert(entry_idx);
                        outcome.permanent_errors.push((entry.name, e.to_string()));
                        if is_multi_entry {
                            on_entry_progress(
                                &outcome.completed_entry_indices,
                                !outcome.enqueued_ids.is_empty(),
                            )
                            .await;
                        }
                    } else {
                        outcome.transient_errors.push((entry.name, e));
                    }
                }
            }
        }

        Ok(outcome)
    }

    /// Owned variant of [`Self::add_nzb_bytes`] avoiding an extra full-buffer copy on plain `.nzb` uploads.
    pub async fn add_nzb_bytes_owned(
        &self,
        filename: &str,
        raw: Vec<u8>,
        opts: AddJobOptions,
    ) -> Result<AddJobOutcome> {
        let raw_len = raw.len();
        let entries =
            Self::extract_and_log_container_entries(filename, raw_len, &opts.source_kind, || {
                extract_nzbs_from_container_owned(filename, raw)
            })?;
        self.ingest_extracted_nzb_entries(entries, opts).await
    }

    async fn ingest_extracted_nzb_entries(
        &self,
        entries: Vec<nzbrush_core::nzb::ExtractedNzbEntry>,
        opts: AddJobOptions,
    ) -> Result<AddJobOutcome> {
        let mut all_ids = Vec::new();
        let mut all_warnings = Vec::new();
        let mut last_rejection = None;

        let mut first_error = None;
        let multi = entries.len() > 1;
        for entry in entries {
            let mut single_opts = opts.clone();
            if multi {
                single_opts.dupe_key = None;
            }
            if single_opts.original_filename.is_none() {
                single_opts.original_filename = Some(entry.name.clone());
            }
            match self
                .ingest_single_nzb(&entry.name, &entry.bytes, single_opts)
                .await
            {
                Ok(out) => {
                    all_ids.extend(out.nzo_ids);
                    all_warnings.extend(out.warnings);
                    if let Some(rej) = out.rejected_reason {
                        last_rejection = Some(rej);
                    }
                }
                Err(e) => {
                    let safe_entry = sanitize_log_filename(&entry.name);
                    let safe_err = sanitize_log_filename(&e.to_string());
                    tracing::warn!(
                        component = "ingest",
                        entry = %safe_entry,
                        error = %safe_err,
                        "Skipped invalid NZB entry from container"
                    );
                    first_error.get_or_insert(e);
                    all_warnings.push(format!("Skipped '{safe_entry}': {safe_err}"));
                }
            }
        }

        if all_ids.is_empty() && last_rejection.is_none() {
            if let Some(err) = first_error {
                return Err(err);
            }
        }
        Ok(AddJobOutcome {
            pre_queue_block: None,
            accepted: !all_ids.is_empty(),
            nzo_ids: all_ids,
            warnings: all_warnings,
            rejected_reason: last_rejection,
        })
    }

    /// Add NZB from a local filesystem path.
    pub async fn add_local_file(
        &self,
        path: &Path,
        mut opts: AddJobOptions,
    ) -> Result<AddJobOutcome> {
        let raw = std::fs::read(path)?;
        let fname = path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "local.nzb".into());
        if opts.source_kind.is_empty() {
            opts.source_kind = "local".into();
        }
        if opts.source_origin.is_empty() {
            opts.source_origin = path.to_string_lossy().into_owned();
        }
        opts.original_filename = Some(fname.clone());
        self.add_nzb_bytes(&fname, &raw, opts).await
    }

    async fn ingest_single_nzb(
        &self,
        entry_name: &str,
        raw: &[u8],
        opts: AddJobOptions,
    ) -> Result<AddJobOutcome> {
        self.ingest_single_nzb_inner(entry_name, raw, opts, None, None, None)
            .await
    }

    pub(super) fn history_job(&self, id: &str) -> Result<Option<JobRecord>> {
        let Some(job) = self.store.get_job(id)? else {
            return Ok(None);
        };
        if !matches!(
            job.status,
            JobStatus::Completed | JobStatus::Failed | JobStatus::Deleted
        ) || !self
            .store
            .get_history_item(id)?
            .is_some_and(|h| matches!(h.status.as_str(), "Completed" | "Failed" | "Deleted"))
        {
            return Ok(None);
        }
        Ok(Some(job))
    }

    /// Reconstruct a portable NZB from stored articles. Private head metadata,
    /// including passwords, retry secrets and indexer links, stays on the server.
    pub fn export_history_nzb(&self, id: &str) -> Result<Option<String>> {
        if self.history_job(id)?.is_none() {
            return Ok(None);
        }
        let Some(xml) = self.store.get_job_nzb_xml(id)? else {
            return Ok(None);
        };
        let mut doc = parse_nzb(xml.as_bytes(), false)?.document;
        doc.meta = Default::default();
        Ok(Some(doc.to_xml()))
    }

    pub async fn rerun_history(&self, id: &str) -> Result<Option<AddJobOutcome>> {
        self.rerun_history_as(id, "history").await
    }

    pub async fn rpc_redownload(&self, id: &str) -> Result<Option<AddJobOutcome>> {
        self.rerun_history_as(id, "rpc-redownload").await
    }

    async fn rerun_history_as(&self, id: &str, source_kind: &str) -> Result<Option<AddJobOutcome>> {
        let Some(job) = self.history_job(id)? else {
            return Ok(None);
        };
        // Avoid external script side effects and credential writes for a known
        // duplicate. The writer repeats the check under lock after ingestion.
        if !job.content_hash.is_empty() && self.store.has_active_content_hash(&job.content_hash)? {
            return Ok(Some(Self::rerun_conflict()));
        }
        let Some(xml) = self.store.get_job_nzb_xml(id)? else {
            return Ok(None);
        };
        // Scripts consume this filename as ORIG_NZB_NAME and $2. Never
        // synthesize it from a potentially edited title or expose a password.
        let filename = job
            .source
            .original_filename
            .as_deref()
            .filter(|name| !name.contains("://"))
            .and_then(|name| name.rsplit(['/', '\\']).next())
            .map(strip_braced_password)
            .filter(|name| !Self::strip_nzb_ext(name).trim().is_empty())
            .unwrap_or_else(|| format!("{id}.nzb"));
        let opts = AddJobOptions {
            name: Some(job.name),
            category: Some(job.category),
            pp: Some(job.pp_level),
            priority: Some(match job.priority {
                Priority::Duplicate | Priority::Paused | Priority::Stop => Priority::Normal,
                p => p,
            }),
            script: Some(job.script),
            password: job.password,
            indexer_header_pw: self.store.get_job_indexer_password(id)?,
            source_kind: source_kind.into(),
            source_origin: id.to_owned(),
            ..Default::default()
        };
        self.ingest_single_nzb_inner(&filename, xml.as_bytes(), opts, None, Some(id), None)
            .await
            .map(Some)
    }

    async fn ingest_single_nzb_inner(
        &self,
        entry_name: &str,
        raw: &[u8],
        opts: AddJobOptions,
        placeholder: Option<&JobRecord>,
        rerun_from: Option<&str>,
        watch_notices: Option<&mut Vec<Notice>>,
    ) -> Result<AddJobOutcome> {
        let cfg = self.config_snapshot();
        let ph_nzo_id = placeholder.map(|p| p.nzo_id.as_str()).unwrap_or("");
        let report = parse_nzb(raw, cfg.allow_incomplete_nzb).inspect_err(|e| {
            tracing::warn!(
                component = "ingest",
                nzo_id = ph_nzo_id,
                entry_name = %sanitize_log_filename(entry_name),
                raw_bytes = raw.len(),
                allow_incomplete = cfg.allow_incomplete_nzb,
                error = %sanitize_log_filename(&e.to_string()),
                "Rejected NZB: parse error"
            );
        })?;
        let nzb = report.document;

        // Derive base display name (stripping `.nzb` and `{{cat}}` prefix / `{{pw}}`)
        let raw_base_name = opts
            .name
            .clone()
            .or_else(|| nzb.meta.title.clone())
            .unwrap_or_else(|| Self::strip_nzb_ext(entry_name).to_string());

        // A saved display name may have been edited after ingest. Treat braces
        // literally and retain the saved category and password.
        let (pref_stripped_name, filename_pw, filename_for_cat, filename_prefix_cat) = if rerun_from
            .is_some()
        {
            (raw_base_name, None, None, None)
        } else {
            let (entry_prefix_cat, entry_without_cat) = split_leading_category_prefix(entry_name);
            let orig_prefix_cat = opts
                .original_filename
                .as_deref()
                .and_then(|f| split_leading_category_prefix(f.trim()).0);
            let filename_for_cat = if entry_prefix_cat.is_some() {
                Some(entry_name.trim())
            } else if orig_prefix_cat.is_some() {
                opts.original_filename.as_deref().map(str::trim)
            } else {
                None
            };
            let filename_prefix_cat = entry_prefix_cat.or(orig_prefix_cat);
            let (pref_stripped_name, filename_pw) = {
                let (_, name_without_cat_prefix) = split_leading_category_prefix(&raw_base_name);
                let pw = extract_braced_password(&name_without_cat_prefix)
                    .or_else(|| extract_braced_password(&entry_without_cat))
                    .or_else(|| {
                        opts.original_filename
                            .as_deref()
                            .and_then(extract_braced_password_after_cat_prefix)
                    })
                    .or_else(|| {
                        nzb.meta
                            .title
                            .as_deref()
                            .and_then(extract_braced_password_after_cat_prefix)
                    });
                (strip_braced_password(&name_without_cat_prefix), pw)
            };
            (
                pref_stripped_name,
                filename_pw,
                filename_for_cat,
                filename_prefix_cat,
            )
        };

        let mut job_name = if pref_stripped_name.is_empty() {
            "unnamed_job".to_string()
        } else {
            pref_stripped_name
        };

        // Resolve category & inherited options.
        // Only forward `filename` when `entry_name` (or outer container `original_filename`) has a
        // leading `{{cat}}` prefix followed by non-empty title content so `{{OnlyPass}}.nzb` is not
        // misclassified as a category.
        let resolved = resolve_category(
            &cfg,
            &CategoryInputs {
                explicit_api_cat: opts.category.as_deref(),
                rss_rule_cat: opts.rss_rule_cat.as_deref(),
                rss_feed_cat: opts.rss_feed_cat.as_deref(),
                rss_entry_cat: opts.rss_entry_cat.as_deref(),
                rss_category_source: opts.rss_category_source,
                watch_subdir_cat: opts.watch_subdir_cat.as_deref(),
                filename: filename_for_cat,
                indexer_header_cats: &opts.indexer_header_cats,
                nzb: Some(&nzb),
            },
            opts.pp,
            opts.priority,
            opts.script.as_deref(),
        );

        let mut category = resolved.category;
        let mut category_source = resolved.matched_source;
        let mut pp_level = resolved.pp_level;
        let mut priority = resolved.priority;
        let mut script = resolved.script;
        let mut fail_immediately: Option<String> = None;

        struct PreScriptAudit {
            script: String,
            decision: &'static str,
            exit_code: i32,
            category: String,
            priority: &'static str,
            pp: i32,
            override_script: String,
            overrode_name: bool,
            overrode_category: bool,
            overrode_pp: bool,
            overrode_priority: bool,
            overrode_script: bool,
        }
        let mut pre_script_audit: Option<PreScriptAudit> = None;
        let mut pre_queue_block = None;

        // Pre-Queue Script hook via `NZBRUSH_*` env vars
        if let Some(ref pre_script) = cfg.pre_script {
            if !pre_script.trim().is_empty() && !pre_script.eq_ignore_ascii_case("none") {
                let groups: Vec<String> = nzb
                    .files
                    .iter()
                    .flat_map(|f| f.groups.iter().cloned())
                    .collect();
                let pre_res = run_pre_queue_script(
                    &cfg,
                    pre_script,
                    raw,
                    crate::scripts::ScanDuplicate {
                        key: opts.dupe_key.as_deref(),
                        score: opts.dupe_score,
                        mode: opts.dupe_mode,
                    },
                    &job_name,
                    pp_level,
                    &category,
                    &script,
                    priority,
                    nzbrush_core::state::nzb_deduplicated_declared_bytes(&nzb),
                    &groups,
                    &opts.source_origin,
                    &[&cfg.api_key, &cfg.nzb_key],
                )
                .await
                .inspect_err(|e| {
                    tracing::warn!(
                        component = "ingest",
                        nzo_id = ph_nzo_id,
                        name = %sanitize_log_filename(&job_name),
                        script = %pre_script,
                        error = %sanitize_log_filename(&e.to_string()),
                        "Pre-queue script execution failed"
                    );
                })?;

                match pre_res.accept_code {
                    0 => {
                        tracing::warn!(
                            component = "ingest",
                            nzo_id = ph_nzo_id,
                            name = %sanitize_log_filename(&job_name),
                            script = %pre_script,
                            decision = "reject",
                            exit_code = pre_res.exit_code,
                            category = %category,
                            category_source = %category_source,
                            "Pre-queue script rejected NZB"
                        );
                        return Ok(AddJobOutcome {
                            pre_queue_block: Some(PreQueueBlock::Rejected),
                            accepted: false,
                            nzo_ids: Vec::new(),
                            warnings: report.warnings,
                            rejected_reason: Some(format!(
                                "Rejected by pre-queue script '{pre_script}'"
                            )),
                        });
                    }
                    2 => {
                        pre_queue_block = Some(PreQueueBlock::MarkedFailed);
                        fail_immediately =
                            Some(format!("Marked failed by pre-queue script '{pre_script}'"));
                    }
                    _ => {}
                }

                let overrode_name = pre_res.override_name.is_some();
                let overrode_category = pre_res.override_category.is_some();
                let overrode_pp = pre_res.override_pp.is_some();
                let overrode_priority = pre_res.override_priority.is_some();
                let overrode_script = pre_res.override_script.is_some();

                if let Some(n) = pre_res.override_name {
                    job_name = n;
                }
                if let Some(c) = pre_res.override_category {
                    // Re-resolve inherited defaults if category changed unless script also overrode them
                    let re = resolve_category(
                        &cfg,
                        &CategoryInputs {
                            explicit_api_cat: Some(&c),
                            ..Default::default()
                        },
                        pre_res.override_pp,
                        pre_res.override_priority,
                        pre_res.override_script.as_deref(),
                    );
                    category = re.category;
                    category_source = format!("pre_script:{pre_script}({})", re.matched_source);
                    pp_level = pre_res.override_pp.unwrap_or(re.pp_level);
                    priority = pre_res.override_priority.unwrap_or(re.priority);
                    script = pre_res.override_script.unwrap_or(re.script);
                } else {
                    if let Some(p) = pre_res.override_pp {
                        pp_level = p;
                    }
                    if let Some(s) = pre_res.override_script {
                        script = s;
                    }
                    if let Some(pr) = pre_res.override_priority {
                        priority = pr;
                    }
                }

                let decision = if pre_res.accept_code == 2 {
                    "fail"
                } else if priority == Priority::Paused {
                    "pause"
                } else {
                    "accept"
                };
                pre_script_audit = Some(PreScriptAudit {
                    script: pre_script.clone(),
                    decision,
                    exit_code: pre_res.exit_code,
                    category: category.clone(),
                    priority: priority.label(),
                    pp: pp_level.as_i32(),
                    override_script: script.clone(),
                    overrode_name,
                    overrode_category,
                    overrode_pp,
                    overrode_priority,
                    overrode_script,
                });
            }
        }

        // An explicit rerun intentionally matches History. The insert below
        // still rejects an identical active download, even for concurrent requests.
        let oversized = cfg.size_limit > 0 && nzb.total_declared_bytes() > cfg.size_limit;
        if oversized {
            priority = Priority::Low;
        }
        let mut paused = oversized
            || report.recovered_incomplete
            || priority == Priority::Paused
            || placeholder.map(|ph| ph.paused).unwrap_or(false);
        let duplicate_candidate = || AddJobOutcome {
            pre_queue_block: None,
            accepted: false,
            nzo_ids: Vec::new(),
            warnings: report.warnings.clone(),
            rejected_reason: Some(NzbError::DuplicateCandidate.to_string()),
        };
        let default_key = (opts.dupe_mode != nzbrush_core::config::DupeMode::Score)
            .then(|| job_name.to_lowercase());
        let rank = opts
            .dupe_key
            .as_deref()
            .map(str::trim)
            .filter(|key| !key.is_empty())
            .or(default_key.as_deref())
            .map(|key| (key, opts.dupe_score, opts.dupe_mode));
        let mut duplicate_of: Option<String> = None;
        let mut dup_audit: Option<DupAudit> = None;
        if fail_immediately.is_none() && rerun_from.is_none() && rank.is_none() {
            let dup_decision = check_duplicate(&self.store, &cfg, &job_name, &nzb.content_hash)?;
            match backup_names::check(&cfg, entry_name, dup_decision) {
                DupDecision::Unique => {}
                DupDecision::Duplicate {
                    action,
                    matched_nzo_id,
                    reason,
                } => match action {
                    DupAction::Off => {}
                    DupAction::Ignore => {
                        let safe_name = sanitize_log_filename(&job_name);
                        if let Some(ref pa) = pre_script_audit {
                            tracing::info!(
                                component = "ingest",
                                nzo_id = ph_nzo_id,
                                name = %safe_name,
                                script = %pa.script,
                                decision = pa.decision,
                                exit_code = pa.exit_code,
                                category = %pa.category,
                                priority = pa.priority,
                                pp = pa.pp,
                                script_override = if pa.override_script.is_empty() { "-" } else { pa.override_script.as_str() },
                                "Pre-queue script decision"
                            );
                        }
                        if cfg.warn_dupl_jobs {
                            let redacted =
                                scrub_secrets_in_text(&safe_name, &collect_config_secrets(&cfg));
                            let _ = self.store.record_warning(
                                "WARNING",
                                &format!("Duplicate NZB ignored: {redacted}"),
                            );
                        }
                        DupAudit::log_ignored(ph_nzo_id, &safe_name, &matched_nzo_id, &reason);
                        return Ok(AddJobOutcome {
                            pre_queue_block: None,
                            accepted: false,
                            nzo_ids: Vec::new(),
                            warnings: report.warnings,
                            rejected_reason: Some(format!("Duplicate ignored: {reason}")),
                        });
                    }
                    DupAction::Pause => {
                        paused = true;
                        priority = Priority::Duplicate;
                        dup_audit = Some(DupAudit {
                            action,
                            matched_existing: matched_nzo_id.clone(),
                            reason,
                        });
                        duplicate_of = Some(matched_nzo_id);
                    }
                    DupAction::Fail => {
                        fail_immediately = Some(format!("Duplicate rejected: {reason}"));
                        dup_audit = Some(DupAudit {
                            action,
                            matched_existing: matched_nzo_id.clone(),
                            reason,
                        });
                        duplicate_of = Some(matched_nzo_id);
                    }
                    DupAction::Tag => {
                        job_name = format!("DUPLICATE {job_name}");
                        dup_audit = Some(DupAudit {
                            action,
                            matched_existing: matched_nzo_id.clone(),
                            reason,
                        });
                        duplicate_of = Some(matched_nzo_id);
                    }
                },
            }
        }

        let extensions = nzbrush_core::policy::extensions::ExtensionPolicy::new(&cfg)?;
        let blocked = fail_immediately.is_none()
            && nzb.files.iter().any(|file| {
                // Input volumes removed by post-processing are not output files.
                // Always enforce the policy again on the actual publication plan.
                if cfg.extension_allowlist
                    && !cfg.unwanted_extensions.is_empty()
                    && ((pp_level == PostProcessLevel::Delete
                        && crate::postproc::has_explicit_archive_or_volume_ext(Path::new(
                            &file.filename,
                        )))
                        || (matches!(
                            pp_level,
                            PostProcessLevel::Delete | PostProcessLevel::Unpack
                        ) && cfg.enable_par_cleanup
                            && file.is_par2()))
                {
                    return false;
                }
                std::path::Path::new(&file.filename)
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| extensions.blocks(ext))
            });
        if blocked {
            use nzbrush_core::config::UnwantedExtAction;
            match cfg.unwanted_extensions_mode {
                UnwantedExtAction::Off => {}
                UnwantedExtAction::Pause => paused = true,
                UnwantedExtAction::Fail => {
                    fail_immediately = Some("Unwanted extension in NZB".into())
                }
            }
        }

        // Resolve initial password (manual > filename > nzb meta > indexer header)
        let (effective_pw, mut password_source) = if let Some(pw) = opts.password.clone() {
            (Some(pw), "manual")
        } else if let Some(pw) = filename_pw {
            (Some(pw), "filename")
        } else if let Some(pw) = nzb.meta.password.clone() {
            (Some(pw), "nzb_meta")
        } else if let Some(pw) = opts.indexer_header_pw.clone() {
            (Some(pw), "indexer_header")
        } else {
            (None, "none")
        };

        let explicit_cat_log = opts.category.clone();
        let indexer_header_cats_log = opts.indexer_header_cats.clone();
        let rss_rule_cat_log = opts.rss_rule_cat.clone();
        let rss_feed_cat_log = opts.rss_feed_cat.clone();
        let rss_entry_cat_log = opts.rss_entry_cat.clone();
        let watch_subdir_cat_log = opts.watch_subdir_cat.clone();

        let (nzo_id, work_dir, order, created_at) = match placeholder {
            Some(ph) => (
                ph.nzo_id.clone(),
                ph.work_dir.clone(),
                ph.queue_order,
                ph.created_at,
            ),
            None => {
                let id = format!("NZBrush_nzo_{}", uuid::Uuid::new_v4().simple());
                let wd = cfg.download_dir.join(&id);
                let ord = self.store.next_queue_order()?;
                (id, wd, ord, Timestamp::now().as_second())
            }
        };

        let initial_status = if fail_immediately.is_some() {
            JobStatus::Failed
        } else if paused {
            JobStatus::Paused
        } else {
            JobStatus::Queued
        };

        let secrets = collect_config_secrets(&cfg);
        let safe_source_origin = if opts.source_origin.contains("://") {
            scrub_secrets_in_text(&redact_external_download_url(&opts.source_origin), &secrets)
        } else {
            scrub_secrets_in_text(&opts.source_origin, &secrets)
        };
        let safe_fail_immediately = fail_immediately
            .as_deref()
            .map(|m| scrub_secrets_in_text(m, &secrets));
        let safe_warnings: Vec<String> = report
            .warnings
            .iter()
            .map(|w| scrub_secrets_in_text(w, &secrets))
            .collect();
        let protected_failure_url = self.protect_job_failure_url(opts.failure_url.as_deref())?;

        let mut job = JobRecord {
            nzo_id: nzo_id.clone(),
            name: scrub_secrets_in_text(&job_name, &secrets),
            source: JobSource {
                kind: if opts.source_kind.is_empty() {
                    "upload".into()
                } else {
                    opts.source_kind
                },
                origin: safe_source_origin,
                original_filename: opts
                    .original_filename
                    .or_else(|| Some(entry_name.to_string())),
            },
            category: category.clone(),
            priority,
            pp_level,
            script,
            password: effective_pw,
            status: initial_status,
            paused,
            fail_message: safe_fail_immediately.unwrap_or_else(|| {
                if blocked {
                    "Unwanted extension in NZB".into()
                } else {
                    String::new()
                }
            }),
            recovered_incomplete: report.recovered_incomplete,
            recovered_files: report.recovered_files,
            recovered_segments: report.recovered_segments,
            warnings: safe_warnings,
            content_hash: nzb.content_hash.clone(),
            failure_url: protected_failure_url,
            work_dir: work_dir.clone(),
            final_dir: None,
            queue_order: order,
            created_at,
            completed_at: if fail_immediately.is_some() {
                Some(Timestamp::now().as_second())
            } else {
                None
            },
            bytes_total: nzbrush_core::state::nzb_deduplicated_declared_bytes(&nzb),
            bytes_downloaded: 0,
            post_date: nzb.oldest_post_date(),
            retry_count: 0,
            pre_check_done: false,
            duplicate_of,
            published: false,
            stage_log: Vec::new(),
        };

        if let Some(ph) = placeholder {
            // Reload the latest placeholder row in case the user edited metadata or paused/reordered
            // the job while NZB parsing or `pre_script` ran.
            if let Some(latest_ph) = self.store.get_job(&ph.nzo_id)? {
                if latest_ph.status == JobStatus::Fetching {
                    job.queue_order = latest_ph.queue_order;
                    if latest_ph.name != ph.name
                        && !latest_ph.name.is_empty()
                        && !latest_ph.name.starts_with("Trying to fetch NZB from ")
                    {
                        job.name = latest_ph.name;
                    }
                    if latest_ph.category != ph.category {
                        job.category = latest_ph.category;
                    }
                    if latest_ph.priority != ph.priority {
                        job.priority = latest_ph.priority;
                    }
                    if latest_ph.pp_level != ph.pp_level {
                        job.pp_level = latest_ph.pp_level;
                    }
                    if latest_ph.script != ph.script {
                        job.script = latest_ph.script;
                    }
                    if latest_ph.paused
                        || job.priority == Priority::Paused
                        || self.paused_jobs.lock().contains(&nzo_id)
                    {
                        job.paused = true;
                        if job.status == JobStatus::Queued {
                            job.status = JobStatus::Paused;
                        }
                    }
                }
            }
            let safe_job_name = sanitize_log_filename(&job.name);
            let candidate = job.password.clone();
            let replaced = match self.store.replace_fetched_placeholder_sorted_ranked(
                &mut job,
                &nzb,
                Some(ph),
                &cfg.auto_sort,
                rank,
            ) {
                Err(NzbError::DuplicateCandidate) => return Ok(duplicate_candidate()),
                other => other?,
            };
            if job.password != candidate {
                password_source = if job.password.is_some() {
                    "manual"
                } else {
                    "none"
                };
            }
            if !replaced {
                tracing::warn!(
                    component = "ingest",
                    nzo_id = %nzo_id,
                    name = %safe_job_name,
                    reason = "Placeholder job was removed before fetch finished",
                    "Discarded fetched NZB because placeholder was removed"
                );
                return Ok(AddJobOutcome {
                    pre_queue_block: None,
                    accepted: false,
                    nzo_ids: Vec::new(),
                    warnings: report.warnings,
                    rejected_reason: Some(
                        "Placeholder job was removed before fetch finished".into(),
                    ),
                });
            }
        }
        let safe_job_name = sanitize_log_filename(&job.name);

        if let Some(source) = rerun_from {
            std::fs::create_dir_all(&cfg.download_dir)?;
            std::fs::create_dir(&work_dir)?;
            let inserted = self
                .store
                .enqueue_sorted(&job, &nzb, Some(source), &cfg.auto_sort);
            if !matches!(inserted, Ok(true)) {
                let _ = std::fs::remove_dir(&work_dir);
            }
            if !inserted? {
                return Ok(Self::rerun_conflict());
            }
        } else if rank.is_some() && placeholder.is_none() {
            std::fs::create_dir_all(&cfg.download_dir)?;
            std::fs::create_dir(&work_dir)?;
            let outcome = self
                .store
                .enqueue_sorted_ranked(&job, &nzb, None, &cfg.auto_sort, rank);
            if let Err(e) = outcome {
                let _ = std::fs::remove_dir(&work_dir);
                if matches!(e, NzbError::DuplicateCandidate) {
                    return Ok(duplicate_candidate());
                }
                return Err(e);
            }
        } else {
            std::fs::create_dir_all(&work_dir)?;
        }
        // Persist original NZB into work_dir & nzb_backup_dir for orphan recovery
        let nzb_xml = nzb.to_xml();
        let _ = std::fs::write(work_dir.join("__nzbrush_job.nzb"), &nzb_xml);
        backup_names::write(&cfg, entry_name, &nzo_id, &nzb_xml);
        if placeholder.is_none() && rerun_from.is_none() && rank.is_none() {
            self.store
                .enqueue_sorted_ranked(&job, &nzb, None, &cfg.auto_sort, rank)?;
        }
        if let Some(hpw) = opts.indexer_header_pw {
            if let Err(e) = self.store.set_job_indexer_password(&nzo_id, &hpw) {
                tracing::warn!(
                    component = "ingest",
                    nzo_id = %nzo_id,
                    error = %e,
                    "Failed to persist indexer header password"
                );
            }
            self.indexer_passwords.lock().insert(nzo_id.clone(), hpw);
        }

        if let Some(ref pa) = pre_script_audit {
            if pa.decision == "fail" {
                tracing::warn!(
                    component = "ingest",
                    nzo_id = %nzo_id,
                    name = %safe_job_name,
                    script = %pa.script,
                    decision = pa.decision,
                    exit_code = pa.exit_code,
                    category = %pa.category,
                    priority = pa.priority,
                    pp = pa.pp,
                    script_override = if pa.override_script.is_empty() { "-" } else { pa.override_script.as_str() },
                    overrode_name = pa.overrode_name,
                    overrode_category = pa.overrode_category,
                    overrode_pp = pa.overrode_pp,
                    overrode_priority = pa.overrode_priority,
                    overrode_script = pa.overrode_script,
                    "Pre-queue script marked job as failed"
                );
            } else {
                tracing::info!(
                    component = "ingest",
                    nzo_id = %nzo_id,
                    name = %safe_job_name,
                    script = %pa.script,
                    decision = pa.decision,
                    exit_code = pa.exit_code,
                    category = %pa.category,
                    priority = pa.priority,
                    pp = pa.pp,
                    script_override = if pa.override_script.is_empty() { "-" } else { pa.override_script.as_str() },
                    overrode_name = pa.overrode_name,
                    overrode_category = pa.overrode_category,
                    overrode_pp = pa.overrode_pp,
                    overrode_priority = pa.overrode_priority,
                    overrode_script = pa.overrode_script,
                    "Pre-queue script decision"
                );
            }
        }

        if let Some(audit) = dup_audit {
            if cfg.warn_dupl_jobs && matches!(audit.action, DupAction::Pause | DupAction::Fail) {
                let action = if audit.action == DupAction::Pause {
                    "paused"
                } else {
                    "rejected"
                };
                let _ = self.store.record_warning(
                    "WARNING",
                    &format!("Duplicate NZB {action}: {safe_job_name}"),
                );
            }
            audit.log_handled(&nzo_id, &safe_job_name);
        }

        if !report.warnings.is_empty() {
            let safe_warnings: Vec<String> = report
                .warnings
                .iter()
                .map(|w| sanitize_log_filename(w))
                .collect();
            tracing::warn!(
                component = "ingest",
                nzo_id = %nzo_id,
                warnings_count = safe_warnings.len(),
                warnings = ?safe_warnings,
                "NZB parsed with warnings"
            );
        }

        let files_total = nzb.files.len();
        let mut data_files = 0usize;
        let mut par2_index_files = 0usize;
        let mut par2_vol_files = 0usize;
        let mut par2_vol_slices = 0usize;
        for f in &nzb.files {
            if f.is_par2_recovery_volume() {
                par2_vol_files += 1;
                par2_vol_slices = par2_vol_slices.saturating_add(
                    nzbrush_core::nzb::par2_volume_slice_count(&f.filename).unwrap_or(0),
                );
            } else if f.is_par2() {
                par2_index_files += 1;
            } else {
                data_files += 1;
            }
        }
        let total_segments = nzb.total_segments();
        let incomplete_files_dropped = report
            .warnings
            .iter()
            .filter(|w| {
                let l = w.to_ascii_lowercase();
                l.contains("dropped") || l.contains("empty") || l.contains("skipped")
            })
            .count();

        let safe_original_filename = job
            .source
            .original_filename
            .as_deref()
            .map(sanitize_log_filename)
            .unwrap_or_else(|| "-".to_string());
        tracing::info!(
            component = "ingest",
            nzo_id = %nzo_id,
            name = %safe_job_name,
            source_kind = %job.source.kind,
            original_filename = %safe_original_filename,
            status = %job.status.as_str(),
            category = %job.category,
            category_source = %category_source,
            effective_pp = job.pp_level.as_i32(),
            priority = %job.priority.label(),
            script = if job.script.is_empty() { "-" } else { job.script.as_str() },
            has_password = job.password.is_some(),
            password_source,
            files_total,
            data_files,
            par2_index_files,
            par2_vol_files,
            par2_vol_slices,
            total_segments,
            bytes_total = job.bytes_total,
            incomplete_nzb = report.incomplete,
            recovered_incomplete = report.recovered_incomplete,
            incomplete_files_dropped,
            replaced_placeholder = placeholder.is_some(),
            "Accepted NZB job"
        );

        if tracing::enabled!(tracing::Level::DEBUG) {
            let nzb_meta_cat = nzb.meta.all_categories();
            let mut nzb_groups: Vec<&str> = Vec::new();
            for f in &nzb.files {
                for g in &f.groups {
                    let g_str = g.as_str();
                    if !nzb_groups.contains(&g_str) {
                        nzb_groups.push(g_str);
                        if nzb_groups.len() >= 20 {
                            break;
                        }
                    }
                }
                if nzb_groups.len() >= 20 {
                    break;
                }
            }
            tracing::debug!(
                component = "ingest",
                nzo_id = %nzo_id,
                resolved_cat = %job.category,
                category_source = %category_source,
                explicit_cat = explicit_cat_log.as_deref().unwrap_or("-"),
                indexer_header_cats = ?indexer_header_cats_log,
                filename_prefix_cat = filename_prefix_cat.as_deref().unwrap_or("-"),
                rss_rule_cat = rss_rule_cat_log.as_deref().unwrap_or("-"),
                rss_feed_cat = rss_feed_cat_log.as_deref().unwrap_or("-"),
                rss_entry_cat = rss_entry_cat_log.as_deref().unwrap_or("-"),
                watch_subdir_cat = watch_subdir_cat_log.as_deref().unwrap_or("-"),
                nzb_meta_cat = ?nzb_meta_cat,
                nzb_groups = ?nzb_groups,
                "Category resolution inputs"
            );

            const MAX_MANIFEST_FILES: usize = 100;
            for (idx, f) in nzb.files.iter().take(MAX_MANIFEST_FILES).enumerate() {
                let role = if f.is_par2_recovery_volume() {
                    "par2_vol"
                } else if f.is_par2() {
                    "par2_index"
                } else {
                    "data"
                };
                let par2_slices =
                    nzbrush_core::nzb::par2_volume_slice_count(&f.filename).unwrap_or(0);
                tracing::debug!(
                    component = "ingest",
                    nzo_id = %nzo_id,
                    idx,
                    filename = %sanitize_log_filename(&f.filename),
                    segments = f.segments.len(),
                    bytes = f.declared_bytes(),
                    role,
                    par2_slices,
                    "NZB manifest file"
                );
            }
            if nzb.files.len() > MAX_MANIFEST_FILES {
                tracing::debug!(
                    component = "ingest",
                    nzo_id = %nzo_id,
                    omitted_files = nzb.files.len() - MAX_MANIFEST_FILES,
                    files_total = nzb.files.len(),
                    "NZB manifest truncated"
                );
            }
        }

        let (event, title, message) = if let Some(fail_reason) = fail_immediately {
            tracing::warn!(
                component = "ingest",
                nzo_id = %nzo_id,
                name = %safe_job_name,
                category = %category,
                reason = %sanitize_log_filename(&fail_reason),
                "Job finalized immediately as Failed during ingest"
            );
            self.record_history_entry(&job, 0, 0)?;
            (
                NotifyEvent::Failed,
                format!("Job Failed: {job_name}"),
                fail_reason,
            )
        } else {
            self.queue_was_active.store(true, Ordering::SeqCst);
            self.notify_queue();
            (
                NotifyEvent::NzbAdded,
                format!("Added: {job_name}"),
                format!("Category: {category}"),
            )
        };
        if let Some(notices) = watch_notices {
            // A slow notification must never strand an already accepted watch claim.
            notices.push(Notice {
                event,
                title,
                message,
                category: Some(category),
                nzo_id: Some(nzo_id.clone()),
                timestamp: Timestamp::now().as_second(),
            });
        } else {
            self.notifier
                .dispatch(
                    &cfg,
                    event,
                    &title,
                    &message,
                    Some(&category),
                    Some(&nzo_id),
                )
                .await;
        }

        Ok(AddJobOutcome {
            pre_queue_block,
            accepted: true,
            nzo_ids: vec![nzo_id],
            warnings: report.warnings,
            rejected_reason: None,
        })
    }
}

fn classify_dup_type(reason: &str) -> &'static str {
    if reason.starts_with("Smart") || reason.contains("Smart duplicate") {
        "smart"
    } else {
        "exact"
    }
}

fn dup_action_label(action: DupAction) -> &'static str {
    match action {
        DupAction::Off => "off",
        DupAction::Ignore => "ignore",
        DupAction::Pause => "pause",
        DupAction::Fail => "fail",
        DupAction::Tag => "tag",
    }
}

pub(super) use nzbrush_core::logging::redact_braced_passwords;

/// Redact URL secrets and any `{{password}}` tokens inside raw filenames, entry names,
/// or log strings so braced NZB passwords never leave logging callsites in plaintext.
pub(super) fn sanitize_log_filename(name: &str) -> String {
    nzbrush_core::logging::redact_braced_passwords(&redact_urls_in_text(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_nzb_bytes() -> &'static [u8] {
        br#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="tester@example.com" date="1700000000" subject="sample &quot;sample.bin&quot; yEnc (1/1)">
    <groups><group>alt.binaries.misc</group></groups>
    <segments><segment bytes="128" number="1">seg1@example.com</segment></segments>
  </file>
</nzb>"#
    }

    #[tokio::test]
    async fn allowlist_defers_transient_volumes_but_not_retained_archives_or_blocklists() {
        for (allow, pp, paused) in [
            (true, PostProcessLevel::Delete, false),
            (true, PostProcessLevel::Unpack, true),
            (false, PostProcessLevel::Delete, true),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let mut cfg = Config::with_base_dir(tmp.path().join("data"));
            cfg.extension_allowlist = allow;
            cfg.enable_par_cleanup = true;
            cfg.unwanted_extensions_mode = nzbrush_core::config::UnwantedExtAction::Pause;
            cfg.unwanted_extensions = vec![if allow { "mkv" } else { "rar" }.into()];
            let engine = NzbEngine::new(cfg).unwrap();
            let xml = std::str::from_utf8(minimal_nzb_bytes()).unwrap();
            let entry = &xml[xml.find("<file ").unwrap()..xml.find("</nzb>").unwrap()];
            let body = ["rar", "r00", "par2"]
                .map(|ext| {
                    entry
                        .replace("sample.bin", &format!("film.{ext}"))
                        .replace("seg1", &format!("seg-{ext}"))
                })
                .join("");
            let add = engine
                .add_nzb_bytes(
                    "film.nzb",
                    xml.replace(entry, &body).as_bytes(),
                    AddJobOptions {
                        pp: Some(pp),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            assert_eq!(
                engine.get_job(&add.nzo_ids[0]).unwrap().unwrap().status,
                if paused {
                    JobStatus::Paused
                } else {
                    JobStatus::Queued
                }
            );
        }
    }

    #[tokio::test]
    async fn extension_allowlist_pauses_before_download() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = Config::with_base_dir(tmp.path().join("data"));
        cfg.extension_allowlist = true;
        cfg.unwanted_extensions_mode = nzbrush_core::config::UnwantedExtAction::Pause;
        cfg.unwanted_extensions = vec!["mkv".into()];
        let engine = NzbEngine::new(cfg).unwrap();
        let add = engine
            .add_nzb_bytes("test.nzb", minimal_nzb_bytes(), AddJobOptions::default())
            .await
            .unwrap();
        let job = engine.get_job(&add.nzo_ids[0]).unwrap().unwrap();
        assert_eq!(job.status, JobStatus::Paused);
        assert!(job.fail_message.contains("Unwanted extension"));
    }

    #[tokio::test]
    async fn duplicate_warning_follows_config_and_redacts_braced_password() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = Config::with_base_dir(tmp.path());
        cfg.no_dupes = DupAction::Ignore;
        let engine = NzbEngine::new(cfg).unwrap();
        let enqueue = || {
            engine.add_nzb_bytes(
                "Demo.{{private}}.nzb",
                minimal_nzb_bytes(),
                AddJobOptions::default(),
            )
        };
        assert!(enqueue().await.unwrap().accepted);
        assert!(!enqueue().await.unwrap().accepted);
        assert!(engine.store.list_warnings().unwrap().is_empty());
        engine.update_config(|c| c.warn_dupl_jobs = true);
        assert!(!enqueue().await.unwrap().accepted);
        engine.update_config(|c| c.no_dupes = DupAction::Pause);
        assert!(enqueue().await.unwrap().accepted);
        let warnings = engine.store.list_warnings().unwrap();
        assert_eq!(warnings.len(), 2);
        assert!(warnings
            .iter()
            .all(|w| w.text.contains("Duplicate NZB") && !w.text.contains("private")));
    }

    #[tokio::test]
    async fn startup_pause_and_size_limit_are_enforced() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = Config::with_base_dir(tmp.path().join("data"));
        cfg.start_paused = true;
        cfg.size_limit = 127;

        let engine = NzbEngine::new(cfg).unwrap();
        assert!(engine.is_global_paused());
        let add = engine
            .add_nzb_bytes("test.nzb", minimal_nzb_bytes(), AddJobOptions::default())
            .await
            .unwrap();
        let job = engine.get_job(&add.nzo_ids[0]).unwrap().unwrap();
        assert!(job.paused);
        assert_eq!(job.priority, Priority::Low);
        assert_eq!(job.status, JobStatus::Paused);
    }

    #[tokio::test]
    async fn download_space_floor_pauses_before_network_io() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = Config::with_base_dir(tmp.path().join("data"));
        cfg.min_free_space_bytes = u64::MAX;
        let engine = NzbEngine::new(cfg).unwrap();
        let add = engine
            .add_nzb_bytes("test.nzb", minimal_nzb_bytes(), AddJobOptions::default())
            .await
            .unwrap();
        let mut job = engine.get_job(&add.nzo_ids[0]).unwrap().unwrap();
        assert!(matches!(
            engine.download_job_files(&mut job).await.unwrap(),
            super::super::checkpoint::DownloadPhaseOutcome::PausedBySpaceFloor(_)
        ));
    }

    #[test]
    fn sanitize_log_filename_redacts_braced_passwords_and_urls() {
        assert_eq!(
            sanitize_log_filename("Movie.2026{{TopSecretPw42}}.nzb"),
            "Movie.2026{{**********}}.nzb"
        );
        assert_eq!(
            sanitize_log_filename("{{movies}}Release{{TopSecretPw42}}.nzb"),
            "{{movies}}Release{{**********}}.nzb"
        );
        assert_eq!(
            sanitize_log_filename("Release{{Pw1}}Part{{Pw2}}.rar"),
            "Release{{**********}}Part{{**********}}.rar"
        );
        assert_eq!(
            sanitize_log_filename("Movie.2026.1080p.nzb"),
            "Movie.2026.1080p.nzb"
        );
        assert_eq!(sanitize_log_filename("Empty{{}}.nzb"), "Empty{{}}.nzb");
        let combined = sanitize_log_filename(
            "https://indexer.example/get?apikey=SUPERKEY99&name=Movie{{TopSecretPw42}}.nzb",
        );
        assert!(
            !combined.contains("SUPERKEY99"),
            "apikey leaked: {combined}"
        );
        assert!(
            !combined.contains("TopSecretPw42"),
            "braced password leaked: {combined}"
        );
        assert!(
            combined.contains("{{**********}}"),
            "expected masked braces: {combined}"
        );
    }

    #[tokio::test]
    async fn braced_category_prefix_and_password_extraction() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = Config::with_base_dir(tmp.path().join("data"));
        cfg.categories = vec![
            CategoryConfig::default(),
            CategoryConfig {
                name: "movies".into(),
                ..Default::default()
            },
        ];
        let engine = NzbEngine::new(cfg).unwrap();

        // 1. {{cat}}Title{{pw}}.nzb -> category = "movies", password = Some("RealPass"), name = "Release"
        let out1 = engine
            .add_nzb_bytes(
                "{{movies}}Release{{RealPass}}.nzb",
                minimal_nzb_bytes(),
                AddJobOptions::default(),
            )
            .await
            .unwrap();
        let job1 = engine.get_job(&out1.nzo_ids[0]).unwrap().unwrap();
        assert_eq!(job1.category, "movies");
        assert_eq!(job1.password.as_deref(), Some("RealPass"));
        assert_eq!(job1.name, "Release");

        // 2. {{cat}}Title.nzb -> category = "movies", password = None, name = "Release"
        let out2 = engine
            .add_nzb_bytes(
                "{{movies}}Release.nzb",
                minimal_nzb_bytes(),
                AddJobOptions::default(),
            )
            .await
            .unwrap();
        let job2 = engine.get_job(&out2.nzo_ids[0]).unwrap().unwrap();
        assert_eq!(job2.category, "movies");
        assert_eq!(job2.password, None);
        assert_eq!(job2.name, "Release");

        // 3. Title{{pw}}.nzb -> category = "*", password = Some("RealPass"), name = "Release"
        let out3 = engine
            .add_nzb_bytes(
                "Release{{RealPass}}.nzb",
                minimal_nzb_bytes(),
                AddJobOptions::default(),
            )
            .await
            .unwrap();
        let job3 = engine.get_job(&out3.nzo_ids[0]).unwrap().unwrap();
        assert_eq!(job3.category, "*");
        assert_eq!(job3.password.as_deref(), Some("RealPass"));
        assert_eq!(job3.name, "Release");

        // 4. {{OnlyPass}}.nzb -> password = Some("OnlyPass"), NOT misclassified as category
        let out4 = engine
            .add_nzb_bytes(
                "{{OnlyPass}}.nzb",
                minimal_nzb_bytes(),
                AddJobOptions::default(),
            )
            .await
            .unwrap();
        let job4 = engine.get_job(&out4.nzo_ids[0]).unwrap().unwrap();
        assert_eq!(job4.category, "*");
        assert_eq!(job4.password.as_deref(), Some("OnlyPass"));

        // 5. opts.name override still extracts RealPass (and never "movies") from entry_name
        let out5 = engine
            .add_nzb_bytes(
                "{{movies}}Release{{RealPass}}.nzb",
                minimal_nzb_bytes(),
                AddJobOptions {
                    name: Some("CustomTitle".into()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let job5 = engine.get_job(&out5.nzo_ids[0]).unwrap().unwrap();
        assert_eq!(job5.category, "movies");
        assert_eq!(job5.password.as_deref(), Some("RealPass"));
        assert_eq!(job5.name, "CustomTitle");

        let out6 = engine
            .add_nzb_bytes(
                "{{movies}}Release.nzb",
                minimal_nzb_bytes(),
                AddJobOptions {
                    name: Some("CustomNoPw".into()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let job6 = engine.get_job(&out6.nzo_ids[0]).unwrap().unwrap();
        assert_eq!(job6.category, "movies");
        assert_eq!(job6.password, None);
        assert_eq!(job6.name, "CustomNoPw");
    }

    fn gzip_stored_bytes(payload: &[u8]) -> Vec<u8> {
        assert!(payload.len() <= u16::MAX as usize);
        let len = payload.len() as u16;
        let mut out = Vec::with_capacity(10 + 5 + payload.len() + 8);
        // RFC 1952 gzip header (deflate, no flags, unknown OS)
        out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff]);
        // RFC 1951 single final stored (uncompressed) DEFLATE block
        out.push(0x01);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(payload);
        // RFC 1952 trailer: CRC32 + ISIZE
        out.extend_from_slice(&crc32fast::hash(payload).to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out
    }

    #[test]
    fn strip_nzb_ext_utf8_and_edge_cases() {
        assert_eq!(NzbEngine::strip_nzb_ext("测试"), "测试");
        assert_eq!(NzbEngine::strip_nzb_ext("测试名"), "测试名");
        assert_eq!(NzbEngine::strip_nzb_ext("测试.nzb"), "测试");
        assert_eq!(NzbEngine::strip_nzb_ext("测试.NZB"), "测试");
        assert_eq!(NzbEngine::strip_nzb_ext("🎬剧集"), "🎬剧集");
        assert_eq!(NzbEngine::strip_nzb_ext("🎬剧集.nZb"), "🎬剧集");
        assert_eq!(NzbEngine::strip_nzb_ext("a"), "a");
        assert_eq!(NzbEngine::strip_nzb_ext(""), "");
        assert_eq!(NzbEngine::strip_nzb_ext(".nzb"), "");
        assert_eq!(NzbEngine::strip_nzb_ext(".NZB"), "");
    }

    #[tokio::test]
    async fn add_nzb_bytes_utf8_filenames_do_not_panic() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = Config::with_base_dir(tmp.path().join("data"));
        cfg.categories = vec![
            CategoryConfig::default(),
            CategoryConfig {
                name: "movies".into(),
                ..Default::default()
            },
        ];
        let engine = NzbEngine::new(cfg).unwrap();

        // 1. Gzipped NZB with non-ASCII Chinese stem ("测试.gz" -> inner entry "测试", 6 bytes,
        //    where `6 - 4 = 2` falls inside the first UTF-8 character).
        let gzipped = gzip_stored_bytes(minimal_nzb_bytes());
        let out_gz = engine
            .add_nzb_bytes("测试.gz", &gzipped, AddJobOptions::default())
            .await
            .unwrap();
        assert!(out_gz.accepted);
        assert_eq!(out_gz.nzo_ids.len(), 1);
        let job_gz = engine.get_job(&out_gz.nzo_ids[0]).unwrap().unwrap();
        assert_eq!(job_gz.name, "测试");
        assert_eq!(job_gz.category, "*");

        // 2. Category-prefixed Chinese NZB filename ("{{movies}}测试电影.nzb").
        let out_cat = engine
            .add_nzb_bytes(
                "{{movies}}测试电影.nzb",
                minimal_nzb_bytes(),
                AddJobOptions::default(),
            )
            .await
            .unwrap();
        assert!(out_cat.accepted);
        assert_eq!(out_cat.nzo_ids.len(), 1);
        let job_cat = engine.get_job(&out_cat.nzo_ids[0]).unwrap().unwrap();
        assert_eq!(job_cat.name, "测试电影");
        assert_eq!(job_cat.category, "movies");
        assert_eq!(job_cat.password, None);

        // 3. Gzipped category-prefixed emoji + Chinese filename with Chinese password.
        let out_emoji = engine
            .add_nzb_bytes(
                "{{movies}}🎬剧集{{秘密123}}.gz",
                &gzipped,
                AddJobOptions::default(),
            )
            .await
            .unwrap();
        assert!(out_emoji.accepted);
        assert_eq!(out_emoji.nzo_ids.len(), 1);
        let job_emoji = engine.get_job(&out_emoji.nzo_ids[0]).unwrap().unwrap();
        assert_eq!(job_emoji.name, "🎬剧集");
        assert_eq!(job_emoji.category, "movies");
        assert_eq!(job_emoji.password.as_deref(), Some("秘密123"));
    }
}
