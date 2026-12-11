use super::*;

impl NzbEngine {
    /// Add one or more NZBs from raw bytes (raw `.nzb` or compressed container `.gz/.bz2/.zip/.rar/.7z`).
    pub async fn add_nzb_bytes(
        &self,
        filename: &str,
        raw: &[u8],
        opts: AddJobOptions,
    ) -> Result<AddJobOutcome> {
        let raw_len = raw.len();
        let entries = extract_nzbs_from_container(filename, raw).inspect_err(|e| {
            tracing::warn!(
                component = "ingest",
                filename = %sanitize_log_filename(filename),
                raw_bytes = raw_len,
                source_kind = if opts.source_kind.is_empty() { "upload" } else { opts.source_kind.as_str() },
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
        self.ingest_extracted_nzb_entries(entries, opts).await
    }

    /// Owned variant of [`Self::add_nzb_bytes`] avoiding an extra full-buffer copy on plain `.nzb` uploads.
    pub async fn add_nzb_bytes_owned(
        &self,
        filename: &str,
        raw: Vec<u8>,
        opts: AddJobOptions,
    ) -> Result<AddJobOutcome> {
        let raw_len = raw.len();
        let entries = extract_nzbs_from_container_owned(filename, raw).inspect_err(|e| {
            tracing::warn!(
                component = "ingest",
                filename = %sanitize_log_filename(filename),
                raw_bytes = raw_len,
                source_kind = if opts.source_kind.is_empty() { "upload" } else { opts.source_kind.as_str() },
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
                    let safe_entry = sanitize_log_filename(&entry.name);
                    let safe_err = sanitize_log_filename(&e.to_string());
                    tracing::warn!(
                        component = "ingest",
                        entry = %safe_entry,
                        error = %safe_err,
                        "Skipped invalid NZB entry from container"
                    );
                    all_warnings.push(format!("Skipped '{safe_entry}': {safe_err}"));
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

        let log_dnzb_name = fetched
            .dnzb_name
            .as_deref()
            .map(sanitize_log_filename)
            .unwrap_or_else(|| "-".to_string());
        tracing::debug!(
            component = "ingest",
            url = %redact_braced_passwords(&redact_url_secrets(url)),
            source_kind = %opts.source_kind,
            filename = %sanitize_log_filename(&fname),
            dnzb_name = %log_dnzb_name,
            header_cats = ?opts.indexer_header_cats,
            has_header_password = fetched.dnzb_password.is_some(),
            has_failure_url = fetched.dnzb_failure_url.is_some(),
            bytes = fetched.bytes.len(),
            attempts = fetched.attempts,
            "Fetched NZB URL for ingestion"
        );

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

        let url_cat_filename = opts
            .original_filename
            .as_deref()
            .or(url_filename.as_deref())
            .map(str::trim)
            .filter(|f| split_leading_category_prefix(f).0.is_some());

        let resolved = resolve_category(
            &cfg,
            &CategoryInputs {
                explicit_api_cat: opts.category.as_deref(),
                rss_rule_cat: opts.rss_rule_cat.as_deref(),
                rss_feed_cat: opts.rss_feed_cat.as_deref(),
                rss_entry_cat: opts.rss_entry_cat.as_deref(),
                watch_subdir_cat: opts.watch_subdir_cat.as_deref(),
                filename: url_cat_filename,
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

        tracing::info!(
            component = "ingest",
            nzo_id = %nzo_id,
            source_kind = %placeholder.source.kind,
            url = %redact_braced_passwords(&safe_url),
            name = %sanitize_log_filename(&placeholder.name),
            explicit_cat = opts.category.as_deref().unwrap_or("-"),
            category = %placeholder.category,
            category_source = %resolved.matched_source,
            priority = %placeholder.priority.label(),
            pp = placeholder.pp_level.as_i32(),
            has_password = opts.password.is_some(),
            "Queued async URL fetch placeholder"
        );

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
                tracing::info!(
                    component = "ingest",
                    nzo_id = %job.nzo_id,
                    url = %redact_braced_passwords(&redact_url_secrets(&pf.raw_url)),
                    "Resuming pending async URL fetch after restart"
                );
                self.spawn_url_fetch_task(job.nzo_id, pf.raw_url, opts);
            } else {
                let eng = Arc::clone(self);
                let nzo_id = job.nzo_id;
                let safe_url = job.source.origin;
                tracing::warn!(
                    component = "ingest",
                    nzo_id = %nzo_id,
                    url = %sanitize_log_filename(&safe_url),
                    "Failing orphaned URL fetch placeholder without stored URL after restart"
                );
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
        let log_url = redact_braced_passwords(&safe_url);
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
                tracing::debug!(
                    component = "ingest",
                    nzo_id = %bg_nzo_id,
                    url = %log_url,
                    "Async URL fetch aborted (shutdown or job cancelled)"
                );
                return;
            }

            let current_placeholder = match eng.store.get_job(&bg_nzo_id) {
                Ok(Some(j)) if j.status == JobStatus::Fetching => j,
                _ => {
                    tracing::debug!(
                        component = "ingest",
                        nzo_id = %bg_nzo_id,
                        url = %log_url,
                        "Async URL fetch discarded because placeholder no longer exists or is not Fetching"
                    );
                    return;
                }
            };

            match fetch_res {
                Ok(fetched) => {
                    let fname = fetched
                        .filename
                        .clone()
                        .unwrap_or_else(|| "download.nzb".into());
                    let safe_fname = sanitize_log_filename(&fname.replace(&url, &safe_url));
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

                    let log_dnzb_name = fetched
                        .dnzb_name
                        .as_deref()
                        .map(sanitize_log_filename)
                        .unwrap_or_else(|| "-".to_string());
                    tracing::debug!(
                        component = "ingest",
                        nzo_id = %bg_nzo_id,
                        url = %log_url,
                        filename = %safe_fname,
                        dnzb_name = %log_dnzb_name,
                        header_cats = ?bg_opts.indexer_header_cats,
                        has_header_password = fetched.dnzb_password.is_some(),
                        has_failure_url = fetched.dnzb_failure_url.is_some(),
                        bytes = fetched.bytes.len(),
                        attempts = fetched.attempts,
                        "Async URL fetch received payload and headers"
                    );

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

                    let entries_count = entries.len();
                    if entries_count != 1 || entries.first().is_some_and(|e| e.name != fname) {
                        let extracted_names: Vec<String> = entries
                            .iter()
                            .take(20)
                            .map(|e| sanitize_log_filename(&e.name))
                            .collect();
                        tracing::debug!(
                            component = "ingest",
                            nzo_id = %bg_nzo_id,
                            container = %safe_fname,
                            extracted_count = entries_count,
                            extracted_names = ?extracted_names,
                            "Extracted NZB entries from fetched URL container"
                        );
                    }

                    let mut replaced_placeholder = false;
                    let mut extra_nzo_ids = Vec::new();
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
                        } else if let Ok(out) = eng
                            .ingest_single_nzb_inner(&entry.name, &entry.bytes, single_opts, None)
                            .await
                        {
                            extra_nzo_ids.extend(out.nzo_ids);
                        }
                    }

                    if replaced_placeholder {
                        tracing::info!(
                            component = "ingest",
                            nzo_id = %bg_nzo_id,
                            url = %log_url,
                            filename = %safe_fname,
                            extracted_entries = entries_count,
                            extra_jobs = extra_nzo_ids.len(),
                            attempts = fetched.attempts,
                            bytes = fetched.bytes.len(),
                            "Async URL fetch completed and replaced placeholder"
                        );
                    } else if let Some(rej) = last_rejection.filter(|_| last_parse_err.is_none()) {
                        if let Ok(Some(_)) = eng.store.take_fetching_placeholder_job(&bg_nzo_id) {
                            let safe_rej = sanitize_log_filename(&rej.replace(&url, &safe_url));
                            tracing::warn!(
                                component = "ingest",
                                nzo_id = %bg_nzo_id,
                                url = %log_url,
                                reason = %safe_rej,
                                "Async URL fetch placeholder removed after rejection"
                            );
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
        let clean_suffix = sanitize_log_filename(&reason_suffix.replace(raw_url, safe_url));
        let fail_msg =
            sanitize_error_paths_for_config(&format!("URL Fetching failed; {clean_suffix}"), &cfg);
        let mut actions = vec![fail_msg.clone()];
        let mut clean_extra_detail: Option<String> = None;
        if let Some(detail) = extra_detail {
            let clean_detail = sanitize_error_paths_for_config(
                &sanitize_log_filename(&detail.replace(raw_url, safe_url)),
                &cfg,
            );
            if !clean_detail.is_empty() && clean_detail != fail_msg {
                clean_extra_detail = Some(clean_detail.clone());
                actions.push(clean_detail);
            }
        }
        tracing::warn!(
            component = "ingest",
            nzo_id = %placeholder.nzo_id,
            url = %redact_braced_passwords(safe_url),
            name = %sanitize_log_filename(&placeholder.name),
            category = %placeholder.category,
            reason = %fail_msg,
            detail = clean_extra_detail.as_deref().unwrap_or("-"),
            "Async URL fetch failed"
        );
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
            .unwrap_or_else(|| strip_nzb_ext(entry_name).to_string());

        let (filename_prefix_cat, entry_without_cat) = split_leading_category_prefix(entry_name);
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

        let mut job_name = if pref_stripped_name.is_empty() {
            "unnamed_job".to_string()
        } else {
            pref_stripped_name
        };

        // Resolve category & inherited options.
        // Only forward `filename` when `entry_name` has a leading `{{cat}}` prefix followed by
        // non-empty title content so `{{OnlyPass}}.nzb` is not misclassified as a category.
        let resolved = resolve_category(
            &cfg,
            &CategoryInputs {
                explicit_api_cat: opts.category.as_deref(),
                rss_rule_cat: opts.rss_rule_cat.as_deref(),
                rss_feed_cat: opts.rss_feed_cat.as_deref(),
                rss_entry_cat: opts.rss_entry_cat.as_deref(),
                watch_subdir_cat: opts.watch_subdir_cat.as_deref(),
                filename: filename_prefix_cat.as_ref().map(|_| entry_name.trim()),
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

        // Duplicate detection
        let mut paused = report.recovered_incomplete
            || priority == Priority::Paused
            || placeholder.map(|ph| ph.paused).unwrap_or(false);
        let mut duplicate_of: Option<String> = None;
        let mut dup_audit: Option<(DupAction, String, String)> = None;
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
                        tracing::warn!(
                            component = "ingest",
                            nzo_id = ph_nzo_id,
                            name = %safe_name,
                            dup_type = classify_dup_type(&reason),
                            action = "ignore",
                            matched_existing = %matched_nzo_id,
                            reason = %sanitize_log_filename(&reason),
                            "Duplicate NZB ignored"
                        );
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
                        dup_audit = Some((action, matched_nzo_id.clone(), reason));
                        duplicate_of = Some(matched_nzo_id);
                    }
                    DupAction::Fail => {
                        fail_immediately = Some(format!("Duplicate rejected: {reason}"));
                        dup_audit = Some((action, matched_nzo_id.clone(), reason));
                        duplicate_of = Some(matched_nzo_id);
                    }
                    DupAction::Tag => {
                        job_name = format!("DUPLICATE {job_name}");
                        dup_audit = Some((action, matched_nzo_id.clone(), reason));
                        duplicate_of = Some(matched_nzo_id);
                    }
                },
            }
        }

        // Resolve initial password (manual > filename > nzb meta > indexer header)
        let (effective_pw, password_source) = if let Some(pw) = opts.password.clone() {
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
            bytes_total: nzbrush_core::state::nzb_deduplicated_declared_bytes(&nzb),
            bytes_downloaded: 0,
            post_date: nzb.oldest_post_date(),
            retry_count: 0,
            pre_check_done: false,
            duplicate_of,
            published: false,
            stage_log: Vec::new(),
        };

        let safe_job_name = sanitize_log_filename(&job.name);
        if placeholder.is_some() {
            let replaced = self.store.replace_placeholder_job_with_nzb(&job, &nzb)?;
            if !replaced {
                tracing::warn!(
                    component = "ingest",
                    nzo_id = %nzo_id,
                    name = %safe_job_name,
                    reason = "Placeholder job was removed before fetch finished",
                    "Discarded fetched NZB because placeholder was removed"
                );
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

        if placeholder.is_none() {
            self.store.insert_job(&job, &nzb)?;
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

        if let Some((action, matched_existing, reason)) = dup_audit {
            let dup_type = classify_dup_type(&reason);
            let action_label = dup_action_label(action);
            let safe_reason = sanitize_log_filename(&reason);
            if action == DupAction::Fail {
                tracing::warn!(
                    component = "ingest",
                    nzo_id = %nzo_id,
                    name = %safe_job_name,
                    dup_type,
                    action = action_label,
                    matched_existing = %matched_existing,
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
                    matched_existing = %matched_existing,
                    reason = %safe_reason,
                    "Duplicate NZB handled"
                );
            }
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

        if let Some(fail_reason) = fail_immediately {
            tracing::warn!(
                component = "ingest",
                nzo_id = %nzo_id,
                name = %safe_job_name,
                category = %category,
                reason = %sanitize_log_filename(&fail_reason),
                "Job finalized immediately as Failed during ingest"
            );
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
        if candidates.is_empty() {
            if !report.skipped_in_progress.is_empty() {
                tracing::debug!(
                    component = "watch",
                    skipped_in_progress = report.skipped_in_progress.len(),
                    "Watch scan deferred in-progress files"
                );
            }
            return Ok(report);
        }

        for cand in candidates {
            let safe_cand_filename = sanitize_log_filename(&cand.filename);
            let raw = match std::fs::read(&cand.path) {
                Ok(b) => b,
                Err(e) => {
                    tracing::warn!(
                        component = "watch",
                        file = %safe_cand_filename,
                        error = %sanitize_log_filename(&e.to_string()),
                        "Failed reading watch folder file"
                    );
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
                    let single_nzo_id = if out.nzo_ids.len() == 1 {
                        out.nzo_ids[0].as_str()
                    } else {
                        ""
                    };
                    let removed = std::fs::remove_file(&cand.path).is_ok();
                    tracing::info!(
                        component = "watch",
                        nzo_id = single_nzo_id,
                        file = %safe_cand_filename,
                        subdir_cat = cand.subdir_category.as_deref().unwrap_or("-"),
                        enqueued = out.nzo_ids.len(),
                        nzo_ids = ?out.nzo_ids,
                        removed,
                        "Ingested NZB from watch folder"
                    );
                    report.enqueued_jobs.extend(out.nzo_ids);
                    if removed {
                        report.removed_files.push(cand.path);
                    }
                }
                Ok(out) => {
                    let reason = out.rejected_reason.unwrap_or_else(|| "Rejected".into());
                    tracing::warn!(
                        component = "watch",
                        file = %safe_cand_filename,
                        subdir_cat = cand.subdir_category.as_deref().unwrap_or("-"),
                        reason = %sanitize_log_filename(&reason),
                        "Watch folder NZB rejected"
                    );
                    report.failed_files.push((cand.path, reason));
                }
                Err(e) => {
                    tracing::warn!(
                        component = "watch",
                        file = %safe_cand_filename,
                        error = %sanitize_log_filename(&e.to_string()),
                        "Failed ingesting watch folder file"
                    );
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
                let safe_bad_url = redact_braced_passwords(&redact_url_secrets(bad_url));
                let safe_err = sanitize_log_filename(err_msg);
                tracing::warn!(
                    component = "rss",
                    feed = %feed.name,
                    url = %safe_bad_url,
                    error = %safe_err,
                    "RSS feed URL fetch failed"
                );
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
            let total_entries = entries.len();
            let mut seeded_count = 0usize;
            let mut feed_enqueued = 0usize;
            let mut feed_rejected = 0usize;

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
                    seeded_count += 1;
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
                    feed_rejected += 1;
                    tracing::debug!(
                        component = "rss",
                        feed = %feed.name,
                        title = %sanitize_log_filename(&entry.title),
                        matched_rule = ?eval.matched_rule_index,
                        "RSS item rejected by filter rules"
                    );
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
                        feed_enqueued += 1;
                        let first_id = add_out.nzo_ids.first().cloned();
                        tracing::info!(
                            component = "rss",
                            nzo_id = first_id.as_deref().unwrap_or(""),
                            feed = %feed.name,
                            title = %sanitize_log_filename(&entry.title),
                            matched_rule = ?eval.matched_rule_index,
                            rule_cat = eval.category.as_deref().unwrap_or("-"),
                            is_cart = feed.is_cart,
                            "Enqueued RSS item"
                        );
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
                    Ok(add_out) => {
                        report.items_rejected += 1;
                        feed_rejected += 1;
                        tracing::warn!(
                            component = "rss",
                            feed = %feed.name,
                            title = %sanitize_log_filename(&entry.title),
                            reason = %sanitize_log_filename(
                                add_out.rejected_reason.as_deref().unwrap_or("rejected")
                            ),
                            "RSS item rejected during NZB ingest"
                        );
                    }
                    Err(e) => {
                        let safe_err = sanitize_log_filename(&e.to_string());
                        tracing::warn!(
                            component = "rss",
                            feed = %feed.name,
                            title = %sanitize_log_filename(&entry.title),
                            url = %redact_braced_passwords(&redact_url_secrets(&entry.url)),
                            error = %safe_err,
                            "RSS item NZB fetch failed"
                        );
                        report
                            .warnings
                            .push(format!("RSS item '{}' fetch failed: {e}", entry.title));
                    }
                }
            }

            if seeded_count > 0 {
                tracing::info!(
                    component = "rss",
                    feed = %feed.name,
                    seeded = seeded_count,
                    "Seeded initial RSS feed items as seen"
                );
            } else if feed_enqueued == 0 && url_errors.is_empty() {
                tracing::trace!(
                    component = "rss",
                    feed = %feed.name,
                    entries = total_entries,
                    rejected = feed_rejected,
                    "RSS feed poll completed with no new downloads"
                );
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
        if !added.is_empty() {
            tracing::info!(
                component = "rss",
                feed = %feed_name,
                enqueued = added.len(),
                nzo_ids = ?added,
                "Re-evaluated stored RSS feed items and enqueued matches"
            );
        } else {
            tracing::debug!(
                component = "rss",
                feed = %feed_name,
                "Re-evaluated stored RSS feed items with no new downloads"
            );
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
            tracing::info!(
                component = "schedule",
                schedule_id = %item.id,
                action = ?item.action,
                "Executing due schedule action"
            );
            match &item.action {
                ScheduleAction::PauseDownload => {
                    self.pause_global(Some(format!("Schedule {}", item.id)))
                        .await;
                }
                ScheduleAction::ResumeDownload => self.resume_global().await,
                ScheduleAction::ScanWatchDir => {
                    if let Err(e) = self.scan_watch_dir(false).await {
                        tracing::warn!(
                            component = "schedule",
                            schedule_id = %item.id,
                            error = %e,
                            "Scheduled watch directory scan failed"
                        );
                    }
                }
                ScheduleAction::ReadRss => {
                    if let Err(e) = self.poll_rss(false).await {
                        tracing::warn!(
                            component = "schedule",
                            schedule_id = %item.id,
                            error = %e,
                            "Scheduled RSS poll failed"
                        );
                    }
                }
                ScheduleAction::Backup => {
                    let bpath = self
                        .config
                        .lock()
                        .admin_dir
                        .join(format!("backup_{}.db", now.as_second()));
                    match self.store.backup_to(&bpath) {
                        Ok(()) => {
                            tracing::info!(
                                component = "schedule",
                                schedule_id = %item.id,
                                backup_path = %bpath.display(),
                                "Scheduled state backup completed"
                            );
                        }
                        Err(e) => {
                            tracing::warn!(
                                component = "schedule",
                                schedule_id = %item.id,
                                backup_path = %bpath.display(),
                                error = %e,
                                "Scheduled state backup failed"
                            );
                        }
                    }
                }
                ScheduleAction::PurgeHistory => {
                    if let Err(e) = self.store.purge_history() {
                        tracing::warn!(
                            component = "schedule",
                            schedule_id = %item.id,
                            error = %e,
                            "Scheduled history purge failed"
                        );
                    }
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

/// Strip a trailing `.nzb` extension case-insensitively.
fn strip_nzb_ext(s: &str) -> &str {
    if s.len() >= 4 && s[s.len() - 4..].eq_ignore_ascii_case(".nzb") {
        &s[..s.len() - 4]
    } else {
        s
    }
}

/// Returns `true` when the remainder after a leading `{{...}}` contains real title content
/// (not empty and not solely an `.nzb` / container extension).
fn remainder_has_title_content(rest: &str) -> bool {
    let mut s = rest.trim();
    for ext in [
        ".nzb.gz", ".nzb.bz2", ".nzb", ".zip", ".rar", ".7z", ".gz", ".bz2",
    ] {
        if s.len() >= ext.len() && s[s.len() - ext.len()..].eq_ignore_ascii_case(ext) {
            s = s[..s.len() - ext.len()].trim();
            break;
        }
    }
    !s.is_empty()
}

/// Separate a leading `{{category}}` prefix from a filename or job name ONLY when non-empty title
/// content follows the prefix (ignoring trailing `.nzb`/container extensions). For inputs like
/// `{{OnlyPass}}.nzb`, returns `(None, trimmed)` so the braced token stays available for password
/// extraction instead of being misclassified as a category.
fn split_leading_category_prefix(raw: &str) -> (Option<String>, String) {
    let trimmed = raw.trim();
    if let Some((cat, rest)) = extract_filename_category_prefix(trimmed) {
        if remainder_has_title_content(&rest) {
            return (Some(cat), rest);
        }
    }
    (None, trimmed.to_string())
}

/// Extract a braced `{{password}}` from a filename or job title AFTER stripping any leading
/// `{{category}}` prefix.
pub(crate) fn extract_braced_password_after_cat_prefix(raw: &str) -> Option<String> {
    let (_, without_cat) = split_leading_category_prefix(raw);
    extract_braced_password(&without_cat)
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
}
