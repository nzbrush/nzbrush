use super::*;

impl NzbEngine {
    /// Add one or more NZBs from raw bytes (raw `.nzb` or compressed container `.gz/.bz2/.zip/.rar/.7z`).
    pub async fn add_nzb_bytes(
        &self,
        filename: &str,
        raw: &[u8],
        opts: AddJobOptions,
    ) -> Result<AddJobOutcome> {
        let entries = extract_nzbs_from_container(filename, raw)?;
        self.ingest_extracted_nzb_entries(entries, opts).await
    }

    /// Owned variant of [`Self::add_nzb_bytes`] avoiding an extra full-buffer copy on plain `.nzb` uploads.
    pub async fn add_nzb_bytes_owned(
        &self,
        filename: &str,
        raw: Vec<u8>,
        opts: AddJobOptions,
    ) -> Result<AddJobOutcome> {
        let entries = extract_nzbs_from_container_owned(filename, raw)?;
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

        for entry in entries {
            let mut single_opts = opts.clone();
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
                    if entries_count_is_one(&all_ids, &all_warnings) {
                        return Err(e);
                    }
                    all_warnings.push(format!("Skipped '{}': {e}", entry.name));
                }
            }
        }

        Ok(AddJobOutcome {
            accepted: !all_ids.is_empty(),
            nzo_ids: all_ids,
            warnings: all_warnings,
            rejected_reason: if last_rejection.is_some() {
                last_rejection
            } else {
                None
            },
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

    /// Fetch and add an NZB from a URL (handling gzip, retries, and `X-DNZB-*` headers).
    pub async fn add_nzb_url(&self, url: &str, mut opts: AddJobOptions) -> Result<AddJobOutcome> {
        let proxy = self.config.lock().proxy.clone();
        let fetched = fetch_nzb_url(url, &proxy, 3, 50).await?;

        let fname = fetched
            .filename
            .clone()
            .unwrap_or_else(|| "download.nzb".into());
        if opts.name.is_none() {
            opts.name = fetched.dnzb_name.clone();
        }
        if opts.indexer_header_cats.is_empty() {
            opts.indexer_header_cats = fetched.category_header_candidates();
        }
        if opts.failure_url.is_none() {
            opts.failure_url = fetched.dnzb_failure_url.clone();
        }
        if opts.indexer_header_pw.is_none() {
            opts.indexer_header_pw = fetched.dnzb_password.clone();
        }
        if opts.source_kind.is_empty() {
            opts.source_kind = "url".into();
        }
        opts.source_origin = url.to_string();
        opts.original_filename = Some(fname.clone());

        self.add_nzb_bytes(&fname, &fetched.bytes, opts).await
    }

    /// Enqueue a URL fetch asynchronously: immediately inserts a `Fetching` placeholder job
    /// into SQLite and returns its `nzo_id`, then fetches and parses the NZB in a background task.
    pub fn enqueue_add_url_async(
        self: &Arc<Self>,
        url: String,
        opts: AddJobOptions,
    ) -> Result<String> {
        let cfg = self.config_snapshot();
        let nzo_id = format!("NZBrush_nzo_{}", uuid::Uuid::new_v4().simple());
        let safe_url = redact_url_secrets(&url);
        let url_filename = url::Url::parse(&safe_url)
            .ok()
            .and_then(|u| u.path_segments()?.next_back().map(String::from))
            .filter(|s| !s.is_empty());

        let resolved = resolve_category(
            &cfg,
            &CategoryInputs {
                explicit_api_cat: opts.category.as_deref(),
                rss_rule_cat: opts.rss_rule_cat.as_deref(),
                rss_feed_cat: opts.rss_feed_cat.as_deref(),
                rss_entry_cat: opts.rss_entry_cat.as_deref(),
                watch_subdir_cat: opts.watch_subdir_cat.as_deref(),
                filename: opts
                    .original_filename
                    .as_deref()
                    .or(url_filename.as_deref()),
                indexer_header_cats: &opts.indexer_header_cats,
                nzb: None,
            },
            opts.pp,
            opts.priority,
            opts.script.as_deref(),
        );

        let placeholder_name = opts
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(|| format!("Trying to fetch NZB from {safe_url}"));

        let order = self.store.next_queue_order()?;
        let placeholder = JobRecord {
            nzo_id: nzo_id.clone(),
            name: placeholder_name,
            source: JobSource {
                kind: if opts.source_kind.is_empty() {
                    "url".into()
                } else {
                    opts.source_kind.clone()
                },
                origin: safe_url.clone(),
                original_filename: opts.original_filename.clone().or(url_filename),
            },
            category: resolved.category,
            priority: resolved.priority,
            pp_level: resolved.pp_level,
            script: resolved.script,
            password: opts.password.clone(),
            status: JobStatus::Fetching,
            paused: false,
            fail_message: String::new(),
            recovered_incomplete: false,
            recovered_files: 0,
            recovered_segments: 0,
            warnings: Vec::new(),
            content_hash: String::new(),
            failure_url: opts.failure_url.clone(),
            work_dir: cfg.download_dir.join(&nzo_id),
            final_dir: None,
            queue_order: order,
            created_at: Timestamp::now().as_second(),
            completed_at: None,
            bytes_total: 0,
            bytes_downloaded: 0,
            post_date: None,
            retry_count: 0,
            pre_check_done: false,
            duplicate_of: None,
            published: false,
            stage_log: Vec::new(),
        };

        let opts_json = serde_json::to_string(&opts).unwrap_or_else(|_| "{}".into());
        self.store
            .insert_placeholder_job_with_fetch(&placeholder, &url, &opts_json)?;

        self.spawn_url_fetch_task(nzo_id.clone(), url, opts);

        Ok(nzo_id)
    }

    /// Scan for any `Fetching` placeholder jobs persisted before a restart/crash and either
    /// re-spawn their background URL fetch (preserving `nzo_id`, metadata, and pause state) or
    /// transition legacy placeholders without a stored raw URL into a `Failed` history entry.
    pub fn recover_pending_fetches(self: &Arc<Self>) {
        let Ok(fetching_jobs) = self.store.list_fetching_jobs_with_urls() else {
            return;
        };
        for (job, pending) in fetching_jobs {
            if let Some(pf) = pending {
                let mut opts: AddJobOptions =
                    serde_json::from_str(&pf.opts_json).unwrap_or_default();
                if opts.name.is_none()
                    && !job.name.is_empty()
                    && !job.name.starts_with("Trying to fetch NZB from ")
                {
                    opts.name = Some(job.name.clone());
                }
                if !job.category.is_empty() && job.category != "*" {
                    opts.category = Some(job.category.clone());
                }
                opts.priority = Some(job.priority);
                opts.pp = Some(job.pp_level);
                if !job.script.is_empty() {
                    opts.script = Some(job.script.clone());
                }
                if opts.password.is_none() && job.password.is_some() {
                    opts.password = job.password.clone();
                }
                if opts.failure_url.is_none() && job.failure_url.is_some() {
                    opts.failure_url = job.failure_url.clone();
                }
                self.spawn_url_fetch_task(job.nzo_id, pf.raw_url, opts);
            } else {
                let eng = Arc::clone(self);
                let nzo_id = job.nzo_id;
                let safe_url = job.source.origin;
                tokio::spawn(async move {
                    eng.fail_url_placeholder(
                        &nzo_id,
                        &safe_url,
                        &safe_url,
                        "interrupted by restart",
                        None,
                    )
                    .await;
                });
            }
        }
    }

    fn spawn_url_fetch_task(
        self: &Arc<Self>,
        bg_nzo_id: String,
        url: String,
        mut bg_opts: AddJobOptions,
    ) {
        let eng = Arc::clone(self);
        let safe_url = redact_url_secrets(&url);
        tokio::spawn(async move {
            let proxy = eng.config.lock().proxy.clone();
            let fetch_res = {
                let shutdown = eng.shutdown_notify.notified();
                tokio::pin!(shutdown);
                shutdown.as_mut().enable();
                if eng.is_shutdown_requested() {
                    return;
                }
                tokio::select! {
                    res = fetch_nzb_url(&url, &proxy, 3, 50) => res,
                    _ = shutdown => return,
                }
            };

            if eng.is_shutdown_requested() || eng.cancelled_jobs.lock().contains(&bg_nzo_id) {
                return;
            }

            let current_placeholder = match eng.store.get_job(&bg_nzo_id) {
                Ok(Some(j)) if j.status == JobStatus::Fetching => j,
                _ => return,
            };

            match fetch_res {
                Ok(fetched) => {
                    let fname = fetched
                        .filename
                        .clone()
                        .unwrap_or_else(|| "download.nzb".into());
                    let safe_fname = redact_urls_in_text(&fname.replace(&url, &safe_url));
                    if bg_opts.name.is_none() {
                        bg_opts.name = fetched.dnzb_name.clone();
                    }
                    if bg_opts.indexer_header_cats.is_empty() {
                        bg_opts.indexer_header_cats = fetched.category_header_candidates();
                    }
                    if bg_opts.failure_url.is_none() {
                        bg_opts.failure_url = fetched.dnzb_failure_url.clone();
                    }
                    if bg_opts.indexer_header_pw.is_none() {
                        bg_opts.indexer_header_pw = fetched.dnzb_password.clone();
                    }
                    if bg_opts.source_kind.is_empty() {
                        bg_opts.source_kind = "url".into();
                    }
                    bg_opts.source_origin = safe_url.clone();
                    bg_opts.original_filename = Some(fname.clone());

                    let entries = match extract_nzbs_from_container(&fname, &fetched.bytes) {
                        Ok(e) if !e.is_empty() => e,
                        Ok(_) => {
                            eng.fail_url_placeholder(
                                &bg_nzo_id,
                                &url,
                                &safe_url,
                                &format!("Empty NZB file {safe_fname}"),
                                None,
                            )
                            .await;
                            return;
                        }
                        Err(e) => {
                            let err_s = e.to_string();
                            eng.fail_url_placeholder(
                                &bg_nzo_id,
                                &url,
                                &safe_url,
                                &format!("Empty NZB file {safe_fname}"),
                                Some(&err_s),
                            )
                            .await;
                            return;
                        }
                    };

                    let mut replaced_placeholder = false;
                    let mut last_parse_err: Option<String> = None;
                    let mut last_rejection: Option<String> = None;

                    for entry in entries {
                        let mut single_opts = bg_opts.clone();
                        if single_opts.original_filename.is_none() {
                            single_opts.original_filename = Some(entry.name.clone());
                        }
                        if !replaced_placeholder {
                            match eng
                                .ingest_single_nzb_inner(
                                    &entry.name,
                                    &entry.bytes,
                                    single_opts,
                                    Some(&current_placeholder),
                                )
                                .await
                            {
                                Ok(out) if out.accepted => {
                                    replaced_placeholder = true;
                                }
                                Ok(out) => {
                                    if let Some(rej) = out.rejected_reason {
                                        last_rejection = Some(rej);
                                    }
                                }
                                Err(e) => {
                                    last_parse_err = Some(e.to_string());
                                }
                            }
                        } else {
                            let _ = eng
                                .ingest_single_nzb_inner(
                                    &entry.name,
                                    &entry.bytes,
                                    single_opts,
                                    None,
                                )
                                .await;
                        }
                    }

                    if !replaced_placeholder {
                        if let Some(rej) = last_rejection.filter(|_| last_parse_err.is_none()) {
                            if let Ok(Some(_)) = eng.store.take_fetching_placeholder_job(&bg_nzo_id)
                            {
                                let safe_rej = redact_urls_in_text(&rej.replace(&url, &safe_url));
                                let _ = eng.store.record_warning("WARNING", &safe_rej);
                            }
                        } else {
                            eng.fail_url_placeholder(
                                &bg_nzo_id,
                                &url,
                                &safe_url,
                                &format!("Empty NZB file {safe_fname}"),
                                last_parse_err.as_deref(),
                            )
                            .await;
                        }
                    }
                }
                Err(e) => {
                    let raw_err = e.to_string();
                    let redacted_e = redact_urls_in_text(&raw_err.replace(&url, &safe_url));
                    eng.fail_url_placeholder(&bg_nzo_id, &url, &safe_url, &redacted_e, None)
                        .await;
                }
            }
        });
    }

    async fn fail_url_placeholder(
        &self,
        nzo_id: &str,
        raw_url: &str,
        safe_url: &str,
        reason_suffix: &str,
        extra_detail: Option<&str>,
    ) {
        if self.cancelled_jobs.lock().contains(nzo_id) {
            return;
        }
        let Ok(Some(mut placeholder)) = self.store.take_failed_fetch_placeholder(nzo_id) else {
            return;
        };
        let cfg = self.config_snapshot();
        let clean_suffix = redact_urls_in_text(&reason_suffix.replace(raw_url, safe_url));
        let fail_msg =
            sanitize_error_paths_for_config(&format!("URL Fetching failed; {clean_suffix}"), &cfg);
        let mut actions = vec![fail_msg.clone()];
        if let Some(detail) = extra_detail {
            let clean_detail = sanitize_error_paths_for_config(
                &redact_urls_in_text(&detail.replace(raw_url, safe_url)),
                &cfg,
            );
            if !clean_detail.is_empty() && clean_detail != fail_msg {
                actions.push(clean_detail);
            }
        }
        placeholder.status = JobStatus::Failed;
        placeholder.fail_message = fail_msg.clone();
        placeholder.completed_at = Some(Timestamp::now().as_second());
        placeholder.stage_log.push(StageLogEntry {
            name: "Source".into(),
            actions: vec![safe_url.to_string()],
        });
        placeholder.stage_log.push(StageLogEntry {
            name: "Fetch".into(),
            actions,
        });
        let _ = self.record_history_entry(&placeholder, 0, 0);
        let _ = self.store.record_warning("WARNING", &fail_msg);
        self.notifier
            .dispatch(
                &cfg,
                NotifyEvent::Failed,
                &format!("Failed: {}", placeholder.name),
                &fail_msg,
                Some(&placeholder.category),
                Some(&placeholder.nzo_id),
            )
            .await;
    }

    async fn ingest_single_nzb(
        &self,
        entry_name: &str,
        raw: &[u8],
        opts: AddJobOptions,
    ) -> Result<AddJobOutcome> {
        self.ingest_single_nzb_inner(entry_name, raw, opts, None)
            .await
    }

    async fn ingest_single_nzb_inner(
        &self,
        entry_name: &str,
        raw: &[u8],
        opts: AddJobOptions,
        placeholder: Option<&JobRecord>,
    ) -> Result<AddJobOutcome> {
        let cfg = self.config_snapshot();
        let report = parse_nzb(raw, cfg.allow_incomplete_nzb)?;
        let nzb = report.document;

        // Derive base display name (stripping `.nzb` and `{{cat}}` prefix / `{{pw}}`)
        let raw_base_name = opts
            .name
            .clone()
            .or_else(|| nzb.meta.title.clone())
            .unwrap_or_else(|| {
                entry_name
                    .strip_suffix(".nzb")
                    .or_else(|| entry_name.strip_suffix(".NZB"))
                    .unwrap_or(entry_name)
                    .to_string()
            });

        let (pref_stripped_name, filename_pw) = {
            let without_cat = extract_filename_category_prefix(&raw_base_name)
                .map(|(_, rest)| {
                    if rest.is_empty() {
                        raw_base_name.clone()
                    } else {
                        rest
                    }
                })
                .unwrap_or_else(|| raw_base_name.clone());
            let pw = extract_braced_password(&raw_base_name)
                .or_else(|| extract_braced_password(entry_name))
                .or_else(|| report.filename_password.clone());
            (strip_braced_password(&without_cat), pw)
        };

        let mut job_name = if pref_stripped_name.is_empty() {
            "unnamed_job".to_string()
        } else {
            pref_stripped_name
        };

        // Resolve category & inherited options
        let resolved = resolve_category(
            &cfg,
            &CategoryInputs {
                explicit_api_cat: opts.category.as_deref(),
                rss_rule_cat: opts.rss_rule_cat.as_deref(),
                rss_feed_cat: opts.rss_feed_cat.as_deref(),
                rss_entry_cat: opts.rss_entry_cat.as_deref(),
                watch_subdir_cat: opts.watch_subdir_cat.as_deref(),
                filename: Some(entry_name),
                indexer_header_cats: &opts.indexer_header_cats,
                nzb: Some(&nzb),
            },
            opts.pp,
            opts.priority,
            opts.script.as_deref(),
        );

        let mut category = resolved.category;
        let mut pp_level = resolved.pp_level;
        let mut priority = resolved.priority;
        let mut script = resolved.script;
        let mut fail_immediately: Option<String> = None;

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
                    &job_name,
                    pp_level,
                    &category,
                    &script,
                    priority,
                    nzb.total_declared_bytes(),
                    &groups,
                    &opts.source_origin,
                    &[&cfg.api_key, &cfg.nzb_key],
                )
                .await?;

                match pre_res.accept_code {
                    0 => {
                        return Ok(AddJobOutcome {
                            accepted: false,
                            nzo_ids: Vec::new(),
                            warnings: report.warnings,
                            rejected_reason: Some(format!(
                                "Rejected by pre-queue script '{pre_script}'"
                            )),
                        });
                    }
                    2 => {
                        fail_immediately =
                            Some(format!("Marked failed by pre-queue script '{pre_script}'"));
                    }
                    _ => {}
                }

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
            }
        }

        // Duplicate detection
        let mut paused = report.recovered_incomplete
            || priority == Priority::Paused
            || placeholder.map(|ph| ph.paused).unwrap_or(false);
        let mut duplicate_of: Option<String> = None;
        if fail_immediately.is_none() {
            let mut dup_decision =
                check_duplicate(&self.store, &cfg, &job_name, &nzb.content_hash)?;
            // If smart-dedup matched the placeholder being replaced, re-check ignoring it.
            if let (Some(ph), DupDecision::Duplicate { matched_nzo_id, .. }) =
                (placeholder, &dup_decision)
            {
                if matched_nzo_id == &ph.nzo_id {
                    let smart_action = if cfg.no_smart_dupes != DupAction::Off {
                        cfg.no_smart_dupes
                    } else {
                        cfg.no_series_dupes
                    };
                    let mut fallback = DupDecision::Unique;
                    if smart_action != DupAction::Off {
                        if let Some(new_key) = smart_dedup_key(&job_name) {
                            for j in self.store.list_active_jobs()? {
                                if j.nzo_id != ph.nzo_id
                                    && j.status != JobStatus::Fetching
                                    && smart_dedup_key(&j.name).as_deref() == Some(new_key.as_str())
                                {
                                    fallback = DupDecision::Duplicate {
                                        action: smart_action,
                                        matched_nzo_id: j.nzo_id,
                                        reason: format!(
                                            "Smart duplicate match ({new_key}) in queue"
                                        ),
                                    };
                                    break;
                                }
                            }
                            if matches!(fallback, DupDecision::Unique) {
                                for h in self.store.list_history(false, false, None, None)? {
                                    if h.status == "Completed"
                                        && smart_dedup_key(&h.name).as_deref()
                                            == Some(new_key.as_str())
                                    {
                                        fallback = DupDecision::Duplicate {
                                            action: smart_action,
                                            matched_nzo_id: h.nzo_id,
                                            reason: format!(
                                                "Smart duplicate match ({new_key}) in history"
                                            ),
                                        };
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    dup_decision = fallback;
                }
            }
            match dup_decision {
                DupDecision::Unique => {}
                DupDecision::Duplicate {
                    action,
                    matched_nzo_id,
                    reason,
                } => match action {
                    DupAction::Off => {}
                    DupAction::Ignore => {
                        return Ok(AddJobOutcome {
                            accepted: false,
                            nzo_ids: Vec::new(),
                            warnings: report.warnings,
                            rejected_reason: Some(format!("Duplicate ignored: {reason}")),
                        });
                    }
                    DupAction::Pause => {
                        paused = true;
                        priority = Priority::Duplicate;
                        duplicate_of = Some(matched_nzo_id);
                    }
                    DupAction::Fail => {
                        fail_immediately = Some(format!("Duplicate rejected: {reason}"));
                        duplicate_of = Some(matched_nzo_id);
                    }
                    DupAction::Tag => {
                        job_name = format!("DUPLICATE {job_name}");
                        duplicate_of = Some(matched_nzo_id);
                    }
                },
            }
        }

        // Resolve initial password (manual > filename > nzb meta > indexer header)
        let effective_pw = opts
            .password
            .clone()
            .or(filename_pw)
            .or_else(|| nzb.meta.password.clone())
            .or_else(|| opts.indexer_header_pw.clone());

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

        let job = JobRecord {
            nzo_id: nzo_id.clone(),
            name: job_name.clone(),
            source: JobSource {
                kind: if opts.source_kind.is_empty() {
                    "upload".into()
                } else {
                    opts.source_kind
                },
                origin: opts.source_origin,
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
            fail_message: fail_immediately.clone().unwrap_or_default(),
            recovered_incomplete: report.recovered_incomplete,
            recovered_files: report.recovered_files,
            recovered_segments: report.recovered_segments,
            warnings: report.warnings.clone(),
            content_hash: nzb.content_hash.clone(),
            failure_url: opts.failure_url,
            work_dir: work_dir.clone(),
            final_dir: None,
            queue_order: order,
            created_at,
            completed_at: if fail_immediately.is_some() {
                Some(Timestamp::now().as_second())
            } else {
                None
            },
            bytes_total: nzb.total_declared_bytes(),
            bytes_downloaded: 0,
            post_date: nzb.oldest_post_date(),
            retry_count: 0,
            pre_check_done: false,
            duplicate_of,
            published: false,
            stage_log: Vec::new(),
        };

        if placeholder.is_some() {
            let replaced = self.store.replace_placeholder_job_with_nzb(&job, &nzb)?;
            if !replaced {
                return Ok(AddJobOutcome {
                    accepted: false,
                    nzo_ids: Vec::new(),
                    warnings: report.warnings,
                    rejected_reason: Some(
                        "Placeholder job was removed before fetch finished".into(),
                    ),
                });
            }
        }

        std::fs::create_dir_all(&work_dir)?;
        // Persist original NZB into work_dir & nzb_backup_dir for orphan recovery
        let nzb_xml = nzb.to_xml();
        let _ = std::fs::write(work_dir.join("__nzbrush_job.nzb"), &nzb_xml);
        if let Some(ref bdir) = cfg.nzb_backup_dir {
            let _ = std::fs::create_dir_all(bdir);
            let _ = std::fs::write(bdir.join(format!("{nzo_id}.nzb")), &nzb_xml);
        }

        if let Some(hpw) = opts.indexer_header_pw {
            self.indexer_passwords.lock().insert(nzo_id.clone(), hpw);
        }

        if placeholder.is_none() {
            self.store.insert_job(&job, &nzb)?;
        }

        if let Some(fail_reason) = fail_immediately {
            self.record_history_entry(&job, 0, 0)?;
            self.notifier
                .dispatch(
                    &cfg,
                    NotifyEvent::Failed,
                    &format!("Job Failed: {job_name}"),
                    &fail_reason,
                    Some(&category),
                    Some(&nzo_id),
                )
                .await;
        } else {
            self.queue_was_active.store(true, Ordering::SeqCst);
            self.notify_queue();
            self.notifier
                .dispatch(
                    &cfg,
                    NotifyEvent::NzbAdded,
                    &format!("Added: {job_name}"),
                    &format!("Category: {category}"),
                    Some(&category),
                    Some(&nzo_id),
                )
                .await;
        }

        Ok(AddJobOutcome {
            accepted: true,
            nzo_ids: vec![nzo_id],
            warnings: report.warnings,
            rejected_reason: None,
        })
    }

    // =========================================================================
    // Watch Folder, RSS, Indexers, Schedules
    // =========================================================================

    /// Scan configured `watch_dir` once (manual or periodic trigger).
    pub async fn scan_watch_dir(
        &self,
        require_two_pass_stability: bool,
    ) -> Result<WatchScanReport> {
        let mut report = WatchScanReport::default();
        let Some(watch_dir) = self.config.lock().watch_dir.clone() else {
            return Ok(report);
        };
        let (candidates, skipped) = self
            .watch_scanner
            .discover_candidates(&watch_dir, require_two_pass_stability)?;
        report.skipped_in_progress = skipped;

        for cand in candidates {
            let raw = match std::fs::read(&cand.path) {
                Ok(b) => b,
                Err(e) => {
                    report.failed_files.push((cand.path, e.to_string()));
                    continue;
                }
            };
            let opts = AddJobOptions {
                watch_subdir_cat: cand.subdir_category.clone(),
                source_kind: "watch".into(),
                source_origin: cand.path.to_string_lossy().into_owned(),
                original_filename: Some(cand.filename.clone()),
                ..Default::default()
            };
            match self.add_nzb_bytes(&cand.filename, &raw, opts).await {
                Ok(out) if out.accepted => {
                    report.enqueued_jobs.extend(out.nzo_ids);
                    if std::fs::remove_file(&cand.path).is_ok() {
                        report.removed_files.push(cand.path);
                    }
                }
                Ok(out) => {
                    report.failed_files.push((
                        cand.path,
                        out.rejected_reason.unwrap_or_else(|| "Rejected".into()),
                    ));
                }
                Err(e) => {
                    report.failed_files.push((cand.path, e.to_string()));
                }
            }
        }

        Ok(report)
    }

    /// Poll all enabled RSS feeds with per-feed and per-URL failure isolation.
    pub async fn poll_rss(&self, force_download_initial: bool) -> Result<RssPollReport> {
        let cfg = self.config_snapshot();
        let enabled: Vec<RssFeedConfig> = cfg
            .rss_feeds
            .iter()
            .filter(|f| f.enabled)
            .cloned()
            .collect();
        self.poll_rss_feeds_list(&cfg, &enabled, force_download_initial)
            .await
    }

    pub(super) async fn poll_rss_feeds_list(
        &self,
        cfg: &Config,
        feeds: &[RssFeedConfig],
        force_download_initial: bool,
    ) -> Result<RssPollReport> {
        let mut report = RssPollReport::default();
        let now = Timestamp::now().as_second();

        for feed in feeds {
            report.feeds_polled += 1;
            let (entries, url_errors) = fetch_rss_feed_detailed(cfg, feed).await;
            for (bad_url, err_msg) in &url_errors {
                report.warnings.push(format!(
                    "RSS feed '{}' URL '{}' failed: {err_msg}",
                    feed.name, bad_url
                ));
            }
            if entries.is_empty() && !url_errors.is_empty() {
                let joined = url_errors
                    .into_iter()
                    .map(|(_, e)| e)
                    .collect::<Vec<_>>()
                    .join("; ");
                report.feeds_failed.push((feed.name.clone(), joined));
                continue;
            }

            let existing = self.store.list_rss_items(&feed.name)?;
            let is_first_poll = existing.is_empty();
            let existing_guids: HashSet<String> = existing.iter().map(|i| i.guid.clone()).collect();
            let existing_urls: HashSet<String> = existing.iter().map(|i| i.url.clone()).collect();

            for entry in entries {
                report.items_seen += 1;
                let already_seen =
                    existing_guids.contains(&entry.guid) || existing_urls.contains(&entry.url);

                if already_seen && !feed.allow_duplicates {
                    continue;
                }

                // First-poll safety: seed items as "seen" without auto-downloading all history,
                // unless this is a cart feed or force_download_initial is set.
                if is_first_poll && !feed.is_cart && !force_download_initial {
                    let rec = RssItemRecord {
                        feed_name: feed.name.clone(),
                        guid: entry.guid.clone(),
                        title: entry.title.clone(),
                        url: entry.url.clone(),
                        pub_date: entry.pub_date,
                        size_bytes: entry.size_bytes,
                        category: entry.category.clone(),
                        status: "seen".into(),
                        nzo_id: None,
                    };
                    self.store.upsert_rss_item(&rec)?;
                    continue;
                }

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
                report.warnings.extend(eval.warnings.clone());

                if !eval.accepted {
                    report.items_rejected += 1;
                    let rec = RssItemRecord {
                        feed_name: feed.name.clone(),
                        guid: entry.guid.clone(),
                        title: entry.title.clone(),
                        url: entry.url.clone(),
                        pub_date: entry.pub_date,
                        size_bytes: entry.size_bytes,
                        category: entry.category.clone(),
                        status: "rejected".into(),
                        nzo_id: None,
                    };
                    self.store.upsert_rss_item(&rec)?;
                    continue;
                }

                let opts = AddJobOptions {
                    name: Some(entry.title.clone()),
                    rss_rule_cat: eval.category.clone(),
                    rss_feed_cat: feed.category.clone(),
                    rss_entry_cat: (!entry.category.trim().is_empty())
                        .then(|| entry.category.clone()),
                    pp: eval.pp.or(feed.pp),
                    script: eval.script.clone().or_else(|| feed.script.clone()),
                    priority: eval.priority.or(feed.priority),
                    source_kind: "rss".into(),
                    source_origin: format!("{}:{}", feed.name, entry.url),
                    ..Default::default()
                };

                match self.add_nzb_url(&entry.url, opts).await {
                    Ok(add_out) if add_out.accepted => {
                        let first_id = add_out.nzo_ids.first().cloned();
                        if let Some(ref id) = first_id {
                            report.items_enqueued.push((
                                feed.name.clone(),
                                entry.title.clone(),
                                id.clone(),
                            ));
                        }
                        if !feed.is_cart {
                            let rec = RssItemRecord {
                                feed_name: feed.name.clone(),
                                guid: entry.guid.clone(),
                                title: entry.title.clone(),
                                url: entry.url.clone(),
                                pub_date: entry.pub_date,
                                size_bytes: entry.size_bytes,
                                category: entry.category.clone(),
                                status: "downloaded".into(),
                                nzo_id: first_id,
                            };
                            self.store.upsert_rss_item(&rec)?;
                        }
                    }
                    Ok(_) => {
                        report.items_rejected += 1;
                    }
                    Err(e) => {
                        report
                            .warnings
                            .push(format!("RSS item '{}' fetch failed: {e}", entry.title));
                    }
                }
            }

            if feed.is_cart {
                self.store.clear_rss_items(&feed.name)?;
            }
        }

        Ok(report)
    }

    /// Re-evaluate stored RSS items for a feed after its filter rules changed.
    pub async fn reevaluate_rss_feed(&self, feed_name: &str) -> Result<Vec<String>> {
        let cfg = self.config_snapshot();
        let Some(feed) = cfg.rss_feeds.iter().find(|f| f.name == feed_name).cloned() else {
            return Ok(Vec::new());
        };
        let matched = reevaluate_stored_feed_items(&self.store, &feed)?;
        let mut added = Vec::new();
        for (mut item, eval) in matched {
            let opts = AddJobOptions {
                name: Some(item.title.clone()),
                rss_rule_cat: eval.category.clone(),
                rss_feed_cat: feed.category.clone(),
                rss_entry_cat: (!item.category.trim().is_empty()).then(|| item.category.clone()),
                pp: eval.pp.or(feed.pp),
                script: eval.script.clone().or_else(|| feed.script.clone()),
                priority: eval.priority.or(feed.priority),
                source_kind: "rss".into(),
                source_origin: format!("{}:{}", feed.name, item.url),
                ..Default::default()
            };
            if let Ok(out) = self.add_nzb_url(&item.url, opts).await {
                if let Some(id) = out.nzo_ids.first().cloned() {
                    item.status = "downloaded".into();
                    item.nzo_id = Some(id.clone());
                    self.store.upsert_rss_item(&item)?;
                    added.push(id);
                }
            }
        }
        Ok(added)
    }

    /// Search configured Newznab indexers.
    pub async fn search_indexers(
        &self,
        query: &str,
        category: Option<&str>,
        offset: usize,
        limit: usize,
    ) -> IndexerSearchResponse {
        let cfg = self.config_snapshot();
        search_indexers(&cfg, query, category, offset, limit).await
    }

    /// Execute any schedule rules due at `now`.
    pub async fn run_schedules_at(&self, now: Timestamp) -> Result<usize> {
        let items = self.config.lock().schedules.clone();
        let due = due_schedules_at(&items, now);
        let count = due.len();
        for item in due {
            match &item.action {
                ScheduleAction::PauseDownload => {
                    self.pause_global(Some(format!("Schedule {}", item.id)))
                        .await;
                }
                ScheduleAction::ResumeDownload => self.resume_global().await,
                ScheduleAction::ScanWatchDir => {
                    let _ = self.scan_watch_dir(false).await;
                }
                ScheduleAction::ReadRss => {
                    let _ = self.poll_rss(false).await;
                }
                ScheduleAction::Backup => {
                    let bpath = self
                        .config
                        .lock()
                        .admin_dir
                        .join(format!("backup_{}.db", now.as_second()));
                    let _ = self.store.backup_to(&bpath);
                }
                ScheduleAction::PurgeHistory => {
                    let _ = self.store.purge_history();
                }
                ScheduleAction::ResetQuota => {
                    self.reset_quota();
                }
                other => self.apply_sync_schedule_action(other),
            }
        }
        Ok(count)
    }

    // =========================================================================
    // Concurrent Download & Post-Processing Scheduler Loops
    // =========================================================================
}

fn entries_count_is_one(ids: &[String], warnings: &[String]) -> bool {
    ids.is_empty() && warnings.is_empty()
}
