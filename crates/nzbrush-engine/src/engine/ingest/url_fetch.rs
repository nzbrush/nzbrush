use super::super::*;
use super::{redact_braced_passwords, sanitize_log_filename};
use crate::fetch_source::{
    protect_failure_url, protect_fetch_opts_fields, resolve_failure_url, resolve_fetch_opts_fields,
    PersistedFetchSource,
};

#[derive(Debug, Clone)]
struct PlaceholderInitialDefaults {
    name: String,
    category: String,
    priority: Priority,
    pp_level: PostProcessLevel,
    script: String,
    password: Option<String>,
    failure_url: Option<String>,
}

fn compute_placeholder_defaults(
    cfg: &Config,
    display_url: &str,
    opts: &AddJobOptions,
) -> (PlaceholderInitialDefaults, String, Option<String>) {
    let secrets = collect_config_secrets(cfg);
    let safe_url = scrub_secrets_in_text(&redact_url_secrets(display_url), &secrets);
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
        cfg,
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
        .map(|s| scrub_secrets_in_text(s, &secrets))
        .unwrap_or_else(|| format!("Trying to fetch NZB from {safe_url}"));

    (
        PlaceholderInitialDefaults {
            name: placeholder_name,
            category: resolved.category,
            priority: resolved.priority,
            pp_level: resolved.pp_level,
            script: resolved.script,
            password: opts.password.clone(),
            failure_url: opts.failure_url.clone(),
        },
        resolved.matched_source,
        url_filename,
    )
}

fn apply_placeholder_user_edits(
    opts: &mut AddJobOptions,
    job: &JobRecord,
    defaults: &PlaceholderInitialDefaults,
) {
    if job.name != defaults.name
        && !job.name.is_empty()
        && !job.name.starts_with("Trying to fetch NZB from ")
    {
        opts.name = Some(job.name.clone());
    }
    if job.category != defaults.category {
        opts.category = Some(job.category.clone());
    }
    if job.priority != defaults.priority {
        opts.priority = Some(job.priority);
    }
    if job.pp_level != defaults.pp_level {
        opts.pp = Some(job.pp_level);
    }
    if job.script != defaults.script {
        opts.script = Some(job.script.clone());
    }
    if job.password != defaults.password {
        opts.password = job.password.clone();
    }
    if job.failure_url != defaults.failure_url && job.failure_url.is_some() {
        opts.failure_url = job.failure_url.clone();
    }
}

impl NzbEngine {
    /// Fetch and add an NZB from a URL (handling gzip, retries, and `X-DNZB-*` headers).
    pub async fn add_nzb_url(&self, url: &str, mut opts: AddJobOptions) -> Result<AddJobOutcome> {
        let proxy = self.config.lock().proxy.clone();
        let fetched = fetch_nzb_url_scheduled(
            url,
            &proxy,
            3,
            50,
            Some(self.http_scheduler.as_ref()),
            Some(&self.shutdown_notify),
        )
        .await?;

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
        opts.source_origin = redact_url_secrets(url);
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
    /// into SQLite (storing secret-bearing URLs strictly in `SecretStore`) and returns its
    /// `nzo_id`, then fetches and parses the NZB in a background task.
    pub fn enqueue_add_url_async(
        self: &Arc<Self>,
        url: String,
        opts: AddJobOptions,
    ) -> Result<String> {
        let source = PersistedFetchSource::from_external_url(&url, &self.secret_store)?;
        self.enqueue_persisted_fetch_async(source, opts)
    }

    /// Enqueue a managed Newznab indexer fetch asynchronously, persisting ONLY the secret-free
    /// `(indexer_id, credential_version, resource_url_without_key, key_param)` descriptor in
    /// SQLite and re-validating live indexer config before any outbound HTTP request.
    pub fn enqueue_managed_indexer_fetch_async(
        self: &Arc<Self>,
        fetch: ManagedIndexerFetch,
        opts: AddJobOptions,
    ) -> Result<String> {
        let source = PersistedFetchSource::from_managed_indexer(fetch);
        self.enqueue_persisted_fetch_async(source, opts)
    }

    pub(super) fn protect_job_failure_url(&self, raw: Option<&str>) -> Result<Option<String>> {
        protect_failure_url(raw, &self.secret_store)
    }

    pub(in crate::engine) fn resolve_job_failure_url(
        &self,
        stored: Option<&str>,
    ) -> std::result::Result<Option<String>, &'static str> {
        resolve_failure_url(stored, &self.secret_store)
    }

    pub(in crate::engine) fn decode_retry_source_opts(
        &self,
        opts_json: &str,
    ) -> Option<AddJobOptions> {
        let mut opts: AddJobOptions = serde_json::from_str(opts_json).ok()?;
        resolve_fetch_opts_fields(
            &mut opts.password,
            &mut opts.indexer_header_pw,
            &self.secret_store,
        );
        Some(opts)
    }

    pub(in crate::engine) fn enqueue_retry_source(
        self: &Arc<Self>,
        raw_url: &str,
        opts_json: &str,
        new_password: Option<String>,
    ) -> Result<std::result::Result<(String, String), String>> {
        let parsed_source = PersistedFetchSource::from_db_string(raw_url);
        let safe_url = parsed_source.display_url();
        let cfg_snap = self.config_snapshot();
        if let Err(reason) = parsed_source.resolve_for_outbound(&cfg_snap, &self.secret_store) {
            return Ok(Err(reason));
        }
        let mut opts: AddJobOptions = serde_json::from_str(opts_json).unwrap_or_default();
        resolve_fetch_opts_fields(
            &mut opts.password,
            &mut opts.indexer_header_pw,
            &self.secret_store,
        );
        if new_password.is_some() {
            opts.password = new_password;
        }
        let new_id = self.enqueue_persisted_fetch_async(parsed_source, opts)?;
        Ok(Ok((new_id, safe_url)))
    }

    fn enqueue_persisted_fetch_async(
        self: &Arc<Self>,
        source: PersistedFetchSource,
        opts: AddJobOptions,
    ) -> Result<String> {
        let cfg = self.config_snapshot();
        let secrets = collect_config_secrets(&cfg);
        let nzo_id = format!("NZBrush_nzo_{}", uuid::Uuid::new_v4().simple());
        let safe_url = scrub_secrets_in_text(&source.display_url(), &secrets);
        let (defaults, matched_source, url_filename) =
            compute_placeholder_defaults(&cfg, &safe_url, &opts);

        let mut persisted_opts = opts.clone();
        protect_fetch_opts_fields(
            &mut persisted_opts.failure_url,
            &mut persisted_opts.password,
            &mut persisted_opts.indexer_header_pw,
            &mut persisted_opts.source_origin,
            &self.secret_store,
        )?;
        let protected_failure_url =
            protect_failure_url(defaults.failure_url.as_deref(), &self.secret_store)?;
        let order = self.store.next_queue_order()?;
        let placeholder = JobRecord {
            nzo_id: nzo_id.clone(),
            name: defaults.name.clone(),
            source: JobSource {
                kind: if opts.source_kind.is_empty() {
                    "url".into()
                } else {
                    opts.source_kind.clone()
                },
                origin: safe_url.clone(),
                original_filename: opts.original_filename.clone().or(url_filename),
            },
            category: defaults.category.clone(),
            priority: defaults.priority,
            pp_level: defaults.pp_level,
            script: defaults.script.clone(),
            password: defaults.password.clone(),
            status: JobStatus::Fetching,
            paused: defaults.priority == Priority::Paused,
            fail_message: String::new(),
            recovered_incomplete: false,
            recovered_files: 0,
            recovered_segments: 0,
            warnings: Vec::new(),
            content_hash: String::new(),
            failure_url: protected_failure_url.clone(),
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

        let persisted_source_str = source.to_db_string();
        let opts_json = serde_json::to_string(&persisted_opts).unwrap_or_else(|_| "{}".into());
        self.store.insert_placeholder_job_with_fetch(
            &placeholder,
            &persisted_source_str,
            &opts_json,
        )?;

        tracing::info!(
            component = "ingest",
            nzo_id = %nzo_id,
            source_kind = %placeholder.source.kind,
            url = %redact_braced_passwords(&safe_url),
            name = %sanitize_log_filename(&placeholder.name),
            explicit_cat = opts.category.as_deref().unwrap_or("-"),
            category = %placeholder.category,
            category_source = %matched_source,
            priority = %placeholder.priority.label(),
            pp = placeholder.pp_level.as_i32(),
            has_password = opts.password.is_some(),
            "Queued async URL fetch placeholder"
        );

        let mut runtime_defaults = defaults;
        runtime_defaults.failure_url = protected_failure_url;
        self.spawn_url_fetch_task(nzo_id.clone(), source, opts, runtime_defaults);

        Ok(nzo_id)
    }

    /// Scan for any `Fetching` placeholder jobs persisted before a restart/crash and either
    /// re-spawn their background URL fetch (preserving `nzo_id`, metadata, and pause state) or
    /// transition legacy placeholders without a stored raw URL into a `Failed` history entry.
    pub fn recover_pending_fetches(self: &Arc<Self>) {
        let Ok(fetching_jobs) = self.store.list_fetching_jobs_with_urls() else {
            return;
        };
        let cfg = self.config_snapshot();
        for (job, pending) in fetching_jobs {
            if let Some(pf) = pending {
                let source = PersistedFetchSource::from_db_string(&pf.raw_url);
                let safe_url = source.display_url();
                let mut opts: AddJobOptions =
                    serde_json::from_str(&pf.opts_json).unwrap_or_default();
                resolve_fetch_opts_fields(
                    &mut opts.password,
                    &mut opts.indexer_header_pw,
                    &self.secret_store,
                );
                let (mut initial_defaults, _, _) =
                    compute_placeholder_defaults(&cfg, &safe_url, &opts);
                initial_defaults.failure_url = job.failure_url.clone();
                // Only promote placeholder row values into `opts` when the user actually modified
                // them away from the initial placeholder defaults, keeping `opts_json`'s `None`s
                // intact so `X-DNZB-Category` still inherits category `pp`, `priority`, and `script`.
                apply_placeholder_user_edits(&mut opts, &job, &initial_defaults);
                let current_defaults = PlaceholderInitialDefaults {
                    name: job.name.clone(),
                    category: job.category.clone(),
                    priority: job.priority,
                    pp_level: job.pp_level,
                    script: job.script.clone(),
                    password: job.password.clone(),
                    failure_url: job.failure_url.clone(),
                };
                tracing::info!(
                    component = "ingest",
                    nzo_id = %job.nzo_id,
                    url = %redact_braced_passwords(&safe_url),
                    "Resuming pending async URL fetch after restart"
                );
                self.spawn_url_fetch_task(job.nzo_id, source, opts, current_defaults);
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
        source: PersistedFetchSource,
        mut bg_opts: AddJobOptions,
        initial_defaults: PlaceholderInitialDefaults,
    ) {
        let eng = Arc::clone(self);
        let safe_url = source.display_url();
        let log_url = redact_braced_passwords(&safe_url);
        tokio::spawn(async move {
            if eng.is_shutdown_requested() || eng.cancelled_jobs.lock().contains(&bg_nzo_id) {
                return;
            }
            let (proxy, resolved_url) = {
                let cfg_snap = eng.config_snapshot();
                match source.resolve_for_outbound(&cfg_snap, &eng.secret_store) {
                    Ok(u) => (cfg_snap.proxy, u),
                    Err(reason) => {
                        eng.fail_url_placeholder(&bg_nzo_id, "", &safe_url, &reason, None)
                            .await;
                        return;
                    }
                }
            };
            let url = resolved_url;
            let fetch_res = {
                let shutdown = eng.shutdown_notify.notified();
                tokio::pin!(shutdown);
                shutdown.as_mut().enable();
                if eng.is_shutdown_requested() {
                    return;
                }
                tokio::select! {
                    res = fetch_nzb_url_scheduled(
                        &url,
                        &proxy,
                        3,
                        50,
                        Some(eng.http_scheduler.as_ref()),
                        Some(&eng.shutdown_notify),
                    ) => res,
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
                    // Preserve any live user edits made to the placeholder while `status == Fetching`.
                    apply_placeholder_user_edits(
                        &mut bg_opts,
                        &current_placeholder,
                        &initial_defaults,
                    );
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
                            // SABnzbd parity: keep `fail_message` as `"URL Fetching failed; Empty NZB file {fname}"`
                            // across corrupt containers while `Some(&err_s)` records the detailed error in `Fetch` stage_log.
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
                        if let Some(sec_ref) = source.secret_ref() {
                            let _ = eng.secret_store.remove_secret(sec_ref);
                        }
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
                            if let Some(sec_ref) = source.secret_ref() {
                                let _ = eng.secret_store.remove_secret(sec_ref);
                            }
                            let secrets = collect_config_secrets(&eng.config_snapshot());
                            let safe_rej = scrub_secrets_in_text(
                                &sanitize_log_filename(&rej.replace(&url, &safe_url)),
                                &secrets,
                            );
                            tracing::warn!(
                                component = "ingest",
                                nzo_id = %bg_nzo_id,
                                url = %log_url,
                                reason = %safe_rej,
                                "Async URL fetch placeholder removed after rejection"
                            );
                            let _ = eng.record_warning("WARNING", &safe_rej);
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
                    let secrets = collect_config_secrets(&eng.config_snapshot());
                    let raw_err = e.to_string();
                    let replaced = if url.is_empty() {
                        raw_err
                    } else {
                        raw_err.replace(&url, &safe_url)
                    };
                    let redacted_e = scrub_secrets_in_text(&replaced, &secrets);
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
        let secrets = collect_config_secrets(&cfg);
        let safe_url_scrubbed = scrub_secrets_in_text(safe_url, &secrets);
        let replaced_suffix = if raw_url.is_empty() {
            reason_suffix.to_string()
        } else {
            reason_suffix.replace(raw_url, &safe_url_scrubbed)
        };
        let clean_suffix =
            scrub_secrets_in_text(&sanitize_log_filename(&replaced_suffix), &secrets);
        let fail_msg = scrub_secrets_in_text(
            &sanitize_error_paths_for_config(&format!("URL Fetching failed; {clean_suffix}"), &cfg),
            &secrets,
        );
        let mut actions = vec![fail_msg.clone()];
        let mut clean_extra_detail: Option<String> = None;
        if let Some(detail) = extra_detail {
            let replaced_detail = if raw_url.is_empty() {
                detail.to_string()
            } else {
                detail.replace(raw_url, &safe_url_scrubbed)
            };
            let clean_detail = scrub_secrets_in_text(
                &sanitize_error_paths_for_config(&sanitize_log_filename(&replaced_detail), &cfg),
                &secrets,
            );
            if !clean_detail.is_empty() && clean_detail != fail_msg {
                clean_extra_detail = Some(clean_detail.clone());
                actions.push(clean_detail);
            }
        }
        tracing::warn!(
            component = "ingest",
            nzo_id = %placeholder.nzo_id,
            url = %redact_braced_passwords(&safe_url_scrubbed),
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
            actions: vec![safe_url_scrubbed],
        });
        placeholder.stage_log.push(StageLogEntry {
            name: "Fetch".into(),
            actions,
        });
        let _ = self.record_history_entry(&placeholder, 0, 0);
        let _ = self.record_warning("WARNING", &fail_msg);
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
}
