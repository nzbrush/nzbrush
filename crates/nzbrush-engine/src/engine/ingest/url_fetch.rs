use super::super::*;
use super::{redact_braced_passwords, sanitize_log_filename};
use crate::fetch_source::{
    protect_failure_url, protect_fetch_opts_fields, resolve_failure_url, resolve_fetch_opts_fields,
    PersistedFetchSource, MANAGED_INDEXER_CHANGED_MSG, PROTECTED_FETCH_MISSING_MSG,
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

impl PlaceholderInitialDefaults {
    fn compute(
        cfg: &Config,
        display_url: &str,
        opts: &AddJobOptions,
    ) -> (Self, String, Option<String>) {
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
                rss_category_source: opts.rss_category_source,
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
            Self {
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

    fn apply_user_edits(&self, opts: &mut AddJobOptions, job: &JobRecord) {
        if job.name != self.name
            && !job.name.is_empty()
            && !job.name.starts_with("Trying to fetch NZB from ")
        {
            opts.name = Some(job.name.clone());
        }
        if job.category != self.category {
            opts.category = Some(job.category.clone());
        }
        if job.priority != self.priority {
            opts.priority = Some(job.priority);
        }
        if job.pp_level != self.pp_level {
            opts.pp = Some(job.pp_level);
        }
        if job.script != self.script {
            opts.script = Some(job.script.clone());
        }
        if job.password != self.password {
            opts.password = job.password.clone();
        }
        if job.failure_url != self.failure_url && job.failure_url.is_some() {
            opts.failure_url = job.failure_url.clone();
        }
    }
}

/// RAII registration of an in-flight URL fetch or RSS ingest operation so live DB restores
/// cannot run concurrently with active network fetches or subsequent DB writes.
pub(super) struct ActiveUrlFetchGuard {
    active_ids: Arc<Mutex<HashSet<String>>>,
    nzo_id: String,
}

impl ActiveUrlFetchGuard {
    pub(super) fn enter(active_ids: Arc<Mutex<HashSet<String>>>, nzo_id: String) -> Self {
        active_ids.lock().insert(nzo_id.clone());
        Self { active_ids, nzo_id }
    }

    pub(super) fn enter_guarded(
        restore_gate: &RwLock<()>,
        active_ids: &Arc<Mutex<HashSet<String>>>,
        key: String,
    ) -> Self {
        let _restore_read = restore_gate.read();
        Self::enter(Arc::clone(active_ids), key)
    }
}

impl Drop for ActiveUrlFetchGuard {
    fn drop(&mut self) {
        self.active_ids.lock().remove(&self.nzo_id);
    }
}

impl NzbEngine {
    /// Fetch and add an NZB from a URL (handling gzip, retries, and `X-DNZB-*` headers).
    pub async fn add_nzb_url(&self, url: &str, mut opts: AddJobOptions) -> Result<AddJobOutcome> {
        let _fetch_guard = ActiveUrlFetchGuard::enter_guarded(
            &self.restore_gate,
            &self.active_url_fetch_ids,
            format!("url-fetch-{}", uuid::Uuid::new_v4().simple()),
        );
        let (proxy, attempts) = {
            let cfg = self.config.lock();
            (cfg.proxy.clone(), usize::from(cfg.max_url_retries) + 1)
        };
        let fetched = fetch_nzb_url_scheduled(
            url,
            &proxy,
            attempts,
            50,
            Some(self.http_scheduler.as_ref()),
            Some(&self.shutdown_notify),
        )
        .await?;

        let fname = fetched
            .filename
            .clone()
            .unwrap_or_else(|| "download.nzb".into());
        if opts.source_kind == "rss"
            && {
                let cfg = self.config.lock();
                cfg.rss_filenames
                    || (!cfg.rss_odd_titles.is_empty()
                        && url::Url::parse(url).ok().is_some_and(|source| {
                            source.host_str().is_some_and(|host| {
                                cfg.rss_odd_titles.iter().any(|entry| {
                                    entry.trim_end_matches('/').eq_ignore_ascii_case(host)
                                })
                            })
                        }))
            }
            && fetched
                .filename
                .as_deref()
                .is_some_and(|name| name.to_ascii_lowercase().ends_with(".nzb"))
        {
            opts.name = Some(Self::strip_nzb_ext(&fname).to_owned());
        } else if opts.name.is_none() {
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

    /// Enqueue a managed Newznab indexer fetch asynchronously, storing sensitive/signed/query-bearing
    /// resource URLs strictly in `SecretStore` (referenced by `resource_secret_ref`) while persisting
    /// ONLY the secret-free `(indexer_id, credential_version, key_param)` descriptor in SQLite and
    /// re-validating live indexer config before any outbound HTTP request.
    pub fn enqueue_managed_indexer_fetch_async(
        self: &Arc<Self>,
        fetch: ManagedIndexerFetch,
        opts: AddJobOptions,
    ) -> Result<String> {
        let source = PersistedFetchSource::from_managed_indexer(fetch, &self.secret_store)?;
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
            PlaceholderInitialDefaults::compute(&cfg, &safe_url, &opts);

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
        let mut runtime_defaults = defaults;
        runtime_defaults.failure_url = protected_failure_url;
        {
            // Serialize placeholder insertion + active fetch registration against live DB restores.
            let _restore_read = self.restore_gate.read();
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

            self.spawn_url_fetch_task(nzo_id.clone(), source, opts, runtime_defaults);
        }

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
                self.resume_fetching_job(&cfg, job, pf);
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
                let fetch_guard = ActiveUrlFetchGuard::enter(
                    Arc::clone(&eng.active_url_fetch_ids),
                    nzo_id.clone(),
                );
                tokio::spawn(async move {
                    let _fetch_guard = fetch_guard;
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

    pub(in crate::engine) fn rpc_resume_fetch(
        self: &Arc<Self>,
        id: &str,
        pf: nzbrush_core::state::PendingFetch,
    ) -> Result<bool> {
        // Called on the blocking RPC pool with restore_gate.read and a per-ID
        // admission guard. Never re-use an ID while an older fetch can commit.
        let start = std::time::Instant::now();
        while self.active_url_fetch_ids.lock().contains(id) {
            if start.elapsed() >= Duration::from_secs(5) {
                return Ok(false);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let cfg = self.config_snapshot();
        // Scrubbed backups contain only a display URL. They cannot be replayed.
        let Ok(source) = serde_json::from_str::<PersistedFetchSource>(&pf.raw_url) else {
            return Ok(false);
        };
        if source
            .resolve_for_outbound(&cfg, &self.secret_store)
            .is_err()
            || serde_json::from_str::<AddJobOptions>(&pf.opts_json).is_err()
            || self.is_shutdown_requested()
            || !self.store.rpc_return_deleted(id, true)?
        {
            return Ok(false);
        }
        let Some(job) = self.store.get_job(id)? else {
            return Ok(false);
        };
        self.clear_resume_pause_state(id);
        self.resume_fetching_job(&cfg, job, pf);
        self.notify_queue();
        Ok(true)
    }

    fn resume_fetching_job(
        self: &Arc<Self>,
        cfg: &Config,
        job: JobRecord,
        pf: nzbrush_core::state::PendingFetch,
    ) {
        let source = PersistedFetchSource::from_db_string(&pf.raw_url);
        let safe_url = source.display_url();
        let mut opts: AddJobOptions = serde_json::from_str(&pf.opts_json).unwrap_or_default();
        resolve_fetch_opts_fields(
            &mut opts.password,
            &mut opts.indexer_header_pw,
            &self.secret_store,
        );
        let (mut initial_defaults, _, _) =
            PlaceholderInitialDefaults::compute(cfg, &safe_url, &opts);
        initial_defaults.failure_url = job.failure_url.clone();
        // Only promote placeholder row values into `opts` when the user actually modified
        // them away from the initial placeholder defaults, keeping `opts_json`'s `None`s
        // intact so `X-DNZB-Category` still inherits category `pp`, `priority`, and `script`.
        initial_defaults.apply_user_edits(&mut opts, &job);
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
            "Resuming pending async URL fetch from persisted request"
        );
        self.spawn_url_fetch_task(job.nzo_id, source, opts, current_defaults);
    }

    #[cfg(feature = "test-support")]
    pub fn has_active_url_fetches(&self) -> bool {
        !self.active_url_fetch_ids.lock().is_empty()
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
        if !eng.active_url_fetch_ids.lock().insert(bg_nzo_id.clone()) {
            return;
        }
        let fetch_guard = ActiveUrlFetchGuard {
            active_ids: Arc::clone(&eng.active_url_fetch_ids),
            nzo_id: bg_nzo_id.clone(),
        };
        tokio::spawn(async move {
            let _fetch_guard = fetch_guard;
            if eng.is_shutdown_requested() || eng.cancelled_jobs.lock().contains(&bg_nzo_id) {
                return;
            }
            let (proxy, resolved_url, attempts) = {
                let cfg_snap = eng.config_snapshot();
                match source.resolve_for_outbound(&cfg_snap, &eng.secret_store) {
                    Ok(u) => {
                        let effective_proxy = match &source {
                            PersistedFetchSource::ManagedIndexer { indexer_id, .. } => {
                                let use_proxy = cfg_snap
                                    .indexers
                                    .iter()
                                    .find(|idx| {
                                        idx.enabled && !idx.id.is_empty() && idx.id == *indexer_id
                                    })
                                    .map(|idx| idx.use_proxy)
                                    .unwrap_or(true);
                                if use_proxy {
                                    cfg_snap.proxy
                                } else {
                                    cfg_snap.proxy.direct_http()
                                }
                            }
                            _ => cfg_snap.proxy,
                        };
                        (
                            effective_proxy,
                            u,
                            usize::from(cfg_snap.max_url_retries) + 1,
                        )
                    }
                    Err(reason) => {
                        eng.fail_url_placeholder(&bg_nzo_id, "", &safe_url, &reason, None)
                            .await;
                        return;
                    }
                }
            };
            let url = resolved_url;
            let pre_send_check: PreSendCheck = {
                let eng_check = Arc::clone(&eng);
                let nzo_id_check = bg_nzo_id.clone();
                let source_check = source.clone();
                let expected_url = url.clone();
                Arc::new(move || {
                    if eng_check.is_shutdown_requested()
                        || eng_check.cancelled_jobs.lock().contains(&nzo_id_check)
                        || !eng_check
                            .store
                            .is_pending_fetch(&nzo_id_check)
                            .unwrap_or(false)
                    {
                        return Err("Download cancelled".to_string());
                    }
                    match &source_check {
                        PersistedFetchSource::ManagedIndexer { .. } => {
                            let cfg_snap = eng_check.config_snapshot();
                            let live_url = source_check
                                .resolve_for_outbound(&cfg_snap, &eng_check.secret_store)?;
                            if live_url != expected_url {
                                return Err(MANAGED_INDEXER_CHANGED_MSG.to_string());
                            }
                        }
                        PersistedFetchSource::ProtectedExternal { .. } => {
                            let cfg_snap = eng_check.config_snapshot();
                            let live_url = source_check
                                .resolve_for_outbound(&cfg_snap, &eng_check.secret_store)?;
                            if live_url != expected_url {
                                return Err(PROTECTED_FETCH_MISSING_MSG.to_string());
                            }
                        }
                        PersistedFetchSource::PlainUrl { .. } => {}
                    }
                    Ok(())
                })
            };
            let fetch_res = {
                let shutdown = eng.shutdown_notify.notified();
                tokio::pin!(shutdown);
                shutdown.as_mut().enable();
                if eng.is_shutdown_requested() {
                    return;
                }
                let retired = async {
                    loop {
                        let changed = eng.rpc_fetch_changed.notified();
                        tokio::pin!(changed);
                        changed.as_mut().enable();
                        if !eng.store.is_pending_fetch(&bg_nzo_id).unwrap_or(false) {
                            return;
                        }
                        changed.await;
                    }
                };
                tokio::select! {
                    biased;
                    _=retired=>return,
                    res = fetch_nzb_url_scheduled_with_check(
                        &url,
                        &proxy,
                        attempts,
                        50,
                        Some(eng.http_scheduler.as_ref()),
                        Some(&eng.shutdown_notify),
                        Some(pre_send_check),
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
                    initial_defaults.apply_user_edits(&mut bg_opts, &current_placeholder);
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
                        if entries_count > 1 {
                            single_opts.dupe_key = None;
                        }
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
                                    None,
                                    None,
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
                            .ingest_single_nzb_inner(
                                &entry.name,
                                &entry.bytes,
                                single_opts,
                                None,
                                None,
                                None,
                            )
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
                    let mut secrets = collect_config_secrets(&eng.config_snapshot());
                    secrets.extend(collect_url_secret_values(&url));
                    let raw_err = match &e {
                        NzbError::Config(msg) => msg.clone(),
                        other => other.to_string(),
                    };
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
        let mut secrets = collect_config_secrets(&cfg);
        secrets.extend(collect_url_secret_values(raw_url));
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::origin_rate_limit::{OriginKey, OriginSchedulerConfig};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_counting_mock(
        body: &'static [u8],
    ) -> (u16, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        spawn_counting_mock_response(body, "200 OK").await
    }

    async fn spawn_counting_mock_response(
        body: &'static [u8],
        status: &'static str,
    ) -> (u16, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let port = listener.local_addr().expect("local_addr").port();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let hits_c = Arc::clone(&hits_bg);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    hits_c.fetch_add(1, Ordering::SeqCst);
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.write_all(body).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        (port, hits, handle)
    }

    #[tokio::test]
    async fn rpc_fetching_delete_stops_inflight_and_only_explicit_return_replays_secret() {
        const SAMPLE: &[u8] = br#"<nzb><file poster="p" date="1700000000" subject="test.bin yEnc (1/1)"><groups><group>alt.test</group></groups><segments><segment bytes="100" number="1">seg@test</segment></segments></file></nzb>"#;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://{}/download?apikey=rpc-sentinel-58",
            listener.local_addr().unwrap()
        );
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::with_base_dir(dir.path());
        cfg.proxy.no_proxy = vec!["*".into()];
        let eng = NzbEngine::new(cfg).unwrap();
        let add = || {
            eng.enqueue_add_url_async(url.clone(), Default::default())
                .unwrap()
        };
        let accept = || async {
            let (mut s, _) = tokio::time::timeout(Duration::from_secs(4), listener.accept())
                .await
                .unwrap()
                .unwrap();
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).await.unwrap();
            assert!(String::from_utf8_lossy(&buf[..n]).contains("rpc-sentinel-58"));
            s
        };
        let id = add();
        let mut first = accept().await;
        assert!(eng.rpc_delete_group(&id, "groupdelete").unwrap());
        let pf = eng.store.rpc_fetch_tombstone(&id).unwrap().unwrap();
        assert!(!pf.raw_url.contains("rpc-sentinel-58"));
        let source = PersistedFetchSource::from_db_string(&pf.raw_url);
        let reference = source.secret_ref().unwrap();
        assert!(eng.secret_store.get_secret(reference).unwrap().is_some());
        eng.recover_pending_fetches();
        assert!(eng.list_active_jobs().unwrap().is_empty());
        let mut buf = [0u8; 32];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), first.read(&mut buf))
                .await
                .unwrap()
                .unwrap_or(0),
            0
        );
        let path = dir.path().join("snapshot.db");
        eng.backup_state_db(&path).unwrap();
        let db = std::fs::read(path).unwrap();
        for needle in ["rpc-sentinel-58", reference] {
            assert!(!db.windows(needle.len()).any(|w| w == needle.as_bytes()));
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(150), listener.accept())
                .await
                .is_err()
        );
        assert!(eng.rpc_return_deleted(&id).unwrap());
        assert!(!eng.rpc_return_deleted(&id).unwrap());
        eng.recover_pending_fetches();
        let mut second = accept().await;
        let reply=format!("HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",SAMPLE.len());
        second.write_all(reply.as_bytes()).await.unwrap();
        second.write_all(SAMPLE).await.unwrap();
        tokio::time::timeout(Duration::from_secs(4), async {
            let polling = nzbrush_test_support::Poll::within(std::time::Duration::from_secs(30));
            while eng.active_url_fetch_ids.lock().contains(&id) {
                assert!(!polling.expired(), "condition did not settle");
                polling.retry().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(eng.get_job(&id).unwrap().unwrap().status, JobStatus::Queued);
        assert!(eng.get_history_item(&id).unwrap().is_none());
        assert!(
            tokio::time::timeout(Duration::from_millis(150), listener.accept())
                .await
                .is_err()
        );
        assert!(eng.secret_store.get_secret(reference).unwrap().is_none());
        let other = add();
        let _third = accept().await;
        assert!(eng.rpc_delete_group(&other, "groupdelete").unwrap());
        let source = PersistedFetchSource::from_db_string(
            &eng.store
                .rpc_fetch_tombstone(&other)
                .unwrap()
                .unwrap()
                .raw_url,
        );
        let reference = source.secret_ref().unwrap();
        assert!(eng.rpc_final_history_delete(&other).unwrap());
        assert!(eng.get_job(&other).unwrap().is_none());
        assert!(eng.secret_store.get_secret(reference).unwrap().is_none());
        assert!(!eng.rpc_return_deleted(&other).unwrap());
    }

    #[tokio::test]
    async fn rss_filenames_prefers_attachment_and_falls_back_to_feed_title() {
        for (prefer, attachment, host, expected) in [
            (false, true, "example.invalid", "Feed Title"),
            (false, true, "127.0.0.1/", "Compact.Release"),
            (true, true, "", "Compact.Release"),
            (true, false, "", "Feed Title"),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            let feed = format!(
                "<rss version=\"2.0\"><channel><title>Local</title><item><title>Feed Title</title><guid>local-1</guid><link>{base}/get</link></item></channel></rss>"
            );
            let server = tokio::spawn(async move {
                let nzb = r#"<nzb><file poster="poster" date="100" subject="&quot;file.bin&quot; yEnc (1/1)"><groups><group>alt.test</group></groups><segments><segment bytes="128" number="1">part@example.test</segment></segments></file></nzb>"#;
                let disposition = if attachment {
                    "Content-Disposition: attachment; filename=\"Compact.Release.nzb\"\r\n"
                } else {
                    ""
                };
                for (path, body, headers) in
                    [("/rss", feed.as_str(), ""), ("/get", nzb, disposition)]
                {
                    let (mut socket, _) = listener.accept().await.unwrap();
                    let mut buf = [0u8; 4096];
                    let n = socket.read(&mut buf).await.unwrap();
                    assert!(buf[..n].starts_with(format!("GET {path} ").as_bytes()));
                    let response = format!(
                        "HTTP/1.1 200 OK\r\n{headers}Content-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    socket.write_all(response.as_bytes()).await.unwrap();
                }
            });
            let dir = tempfile::tempdir().unwrap();
            let mut cfg = Config::with_base_dir(dir.path());
            cfg.proxy.no_proxy = vec!["*".into()];
            cfg.rss_filenames = prefer;
            cfg.rss_odd_titles = nzbrush_core::config::rss_filename_hosts(host).unwrap();
            cfg.rss_feeds.push(
                serde_json::from_value(serde_json::json!({
                    "name": "local", "uri": format!("{base}/rss"), "is_cart": true
                }))
                .unwrap(),
            );
            let engine = NzbEngine::new(cfg).unwrap();
            let report = tokio::time::timeout(Duration::from_secs(5), engine.poll_rss(true))
                .await
                .unwrap()
                .unwrap();
            let jobs = engine.list_active_jobs().unwrap();
            assert_eq!(jobs.len(), 1, "{report:?}");
            assert_eq!(jobs[0].name, expected);
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn max_url_retries_counts_only_retries_for_direct_and_background_fetch() {
        for retries in [0, 1] {
            let dir = tempfile::tempdir().unwrap();
            let mut cfg = Config::with_base_dir(dir.path());
            cfg.proxy.no_proxy = vec!["*".into()];
            cfg.max_url_retries = retries;
            let engine = NzbEngine::new(cfg).unwrap();
            let (port, hits, server) =
                spawn_counting_mock_response(b"", "503 Service Unavailable").await;
            let url = format!("http://127.0.0.1:{port}/file.nzb");
            assert!(engine
                .add_nzb_url(&url, AddJobOptions::default())
                .await
                .is_err());
            let attempts = usize::from(retries) + 1;
            assert_eq!(hits.load(Ordering::SeqCst), attempts);
            let id = engine
                .enqueue_add_url_async(url, AddJobOptions::default())
                .unwrap();
            wait_for_failed_history(&engine, &id).await;
            assert_eq!(hits.load(Ordering::SeqCst), attempts * 2);
            server.abort();
        }
    }

    async fn wait_for_waiter(scheduler: &OriginHttpScheduler, origin: &OriginKey) {
        let deadline = nzbrush_test_support::Poll::within(Duration::from_secs(3));
        while !deadline.expired() {
            if scheduler.waiter_count_for(origin) >= 1 {
                return;
            }
            deadline.retry().await;
        }
        panic!(
            "timed out waiting for queued waiter on {origin} (active={}, waiters={})",
            scheduler.active_permits_for(origin),
            scheduler.waiter_count_for(origin)
        );
    }

    async fn wait_for_failed_history(eng: &NzbEngine, nzo_id: &str) -> HistoryRecord {
        let deadline = nzbrush_test_support::Poll::within(Duration::from_secs(5));
        while !deadline.expired() {
            if let Ok(Some(item)) = eng.store.get_history_item(nzo_id) {
                if item.status == "Failed" {
                    assert!(
                        eng.store.get_job(nzo_id).ok().flatten().is_none(),
                        "failed placeholder {nzo_id} must be removed from active queue"
                    );
                    return item;
                }
            }
            deadline.retry().await;
        }
        panic!("timed out waiting for placeholder {nzo_id} to reach Failed history");
    }

    #[tokio::test]
    async fn queued_managed_indexer_fetch_aborts_with_zero_outbound_on_config_change() {
        const SAMPLE_NZB: &[u8] = br#"<?xml version="1.0" encoding="UTF-8"?><nzb xmlns="http://www.newzbin.com/DTD/2003/nzb"></nzb>"#;
        let (port, hits, srv_handle) = spawn_counting_mock(SAMPLE_NZB).await;
        let dir = tempfile::tempdir().expect("tempdir");
        let mut cfg = Config::with_base_dir(dir.path());
        cfg.proxy.no_proxy = vec!["*".into()];
        let scheduler = Arc::new(OriginHttpScheduler::new(OriginSchedulerConfig {
            max_concurrency_per_origin: 1,
            min_start_interval: Duration::ZERO,
            ..Default::default()
        }));
        let eng =
            NzbEngine::new_with_http_scheduler(cfg, Arc::clone(&scheduler)).expect("engine init");

        let api_url = format!("http://127.0.0.1:{port}/api");
        let saved = eng
            .save_indexer_atomic(IndexerFormInput {
                name: "generic_idx_a".into(),
                url: Some(api_url.clone()),
                key_intent: IndexerKeyIntent::Replace("FAKE_SENTINEL_KEY_V1".into()),
                submitted_masked_key: false,
                enabled: Some(true),
                categories: None,
                expected_version: None,
                expected_revision: None,
                use_proxy: None,
                api_limit_count: None,
                api_limit_window_hours: None,
            })
            .expect("save initial indexer")
            .indexer;
        let origin = OriginKey::from_url_str(&api_url).expect("origin");

        // Case 1: Hold origin permit so queued fetch waits in OriginHttpScheduler, then mutate
        // indexer URL + API key before releasing the permit.
        let held_permit = scheduler
            .acquire(&origin, None, Duration::from_secs(2), None, false)
            .await
            .expect("acquire initial permit");
        let nzo_id = eng
            .enqueue_managed_indexer_fetch_async(
                ManagedIndexerFetch {
                    indexer_id: saved.id.clone(),
                    credential_version: saved.credential_version,
                    resource_url_without_key: format!("http://127.0.0.1:{port}/api?t=get&id=rel1"),
                    key_param: Some("apikey".into()),
                    display_url: format!("http://127.0.0.1:{port}/api?t=get&id=rel1"),
                },
                AddJobOptions::default(),
            )
            .expect("enqueue managed fetch");

        wait_for_waiter(&scheduler, &origin).await;

        let updated = eng
            .save_indexer_atomic(IndexerFormInput {
                name: "generic_idx_a".into(),
                url: Some(format!("http://127.0.0.1:{port}/api-v2")),
                key_intent: IndexerKeyIntent::Replace("FAKE_SENTINEL_KEY_V2".into()),
                submitted_masked_key: false,
                enabled: Some(true),
                categories: None,
                expected_version: None,
                expected_revision: None,
                use_proxy: None,
                api_limit_count: None,
                api_limit_window_hours: None,
            })
            .expect("update indexer while queued")
            .indexer;
        assert!(updated.credential_version > saved.credential_version);

        held_permit.finish_success();

        let failed_job = wait_for_failed_history(&eng, &nzo_id).await;
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "stale managed indexer fetch must send strictly 0 outbound requests"
        );
        assert!(
            failed_job
                .fail_message
                .contains("Indexer configuration changed; please re-run search and re-submit"),
            "unexpected fail_message: {}",
            failed_job.fail_message
        );
        assert_eq!(scheduler.active_permits_for(&origin), 0);
        assert_eq!(scheduler.waiter_count_for(&origin), 0);
        assert!(scheduler.remaining_cooldown(&origin).is_none());
        assert_eq!(scheduler.tracked_auth_scope_count(), 0);

        // Case 2: Disabling the indexer while queued also aborts with 0 outbound requests.
        let held_permit_2 = scheduler
            .acquire(&origin, None, Duration::from_secs(2), None, false)
            .await
            .expect("acquire permit 2");
        let nzo_id_2 = eng
            .enqueue_managed_indexer_fetch_async(
                ManagedIndexerFetch {
                    indexer_id: updated.id.clone(),
                    credential_version: updated.credential_version,
                    resource_url_without_key: format!(
                        "http://127.0.0.1:{port}/api-v2?t=get&id=rel2"
                    ),
                    key_param: Some("apikey".into()),
                    display_url: format!("http://127.0.0.1:{port}/api-v2?t=get&id=rel2"),
                },
                AddJobOptions::default(),
            )
            .expect("enqueue managed fetch 2");

        wait_for_waiter(&scheduler, &origin).await;

        eng.save_indexer_atomic(IndexerFormInput {
            name: "generic_idx_a".into(),
            url: None,
            key_intent: IndexerKeyIntent::Keep,
            submitted_masked_key: false,
            enabled: Some(false),
            categories: None,
            expected_version: None,
            expected_revision: None,
            use_proxy: None,
            api_limit_count: None,
            api_limit_window_hours: None,
        })
        .expect("disable indexer while queued");

        held_permit_2.finish_success();

        let failed_job_2 = wait_for_failed_history(&eng, &nzo_id_2).await;
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        assert!(
            failed_job_2
                .fail_message
                .contains("Indexer configuration changed; please re-run search and re-submit"),
            "unexpected fail_message 2: {}",
            failed_job_2.fail_message
        );
        assert_eq!(scheduler.active_permits_for(&origin), 0);
        assert_eq!(scheduler.waiter_count_for(&origin), 0);

        srv_handle.abort();
    }

    #[tokio::test]
    async fn queued_managed_indexer_search_and_test_abort_with_zero_outbound_on_config_change() {
        const EMPTY_RSS: &[u8] = br#"<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><title>Mock</title></channel></rss>"#;
        let (port, hits, srv_handle) = spawn_counting_mock(EMPTY_RSS).await;
        let dir = tempfile::tempdir().expect("tempdir");
        let mut cfg = Config::with_base_dir(dir.path());
        cfg.proxy.no_proxy = vec!["*".into()];
        cfg.search_enabled = true;
        let scheduler = Arc::new(OriginHttpScheduler::new(OriginSchedulerConfig {
            max_concurrency_per_origin: 1,
            min_start_interval: Duration::ZERO,
            ..Default::default()
        }));
        let eng =
            NzbEngine::new_with_http_scheduler(cfg, Arc::clone(&scheduler)).expect("engine init");

        let api_url = format!("http://127.0.0.1:{port}/api");
        let saved = eng
            .save_indexer_atomic(IndexerFormInput {
                name: "generic_search_idx".into(),
                url: Some(api_url.clone()),
                key_intent: IndexerKeyIntent::Replace("FAKE_SEARCH_KEY_V1".into()),
                submitted_masked_key: false,
                enabled: Some(true),
                categories: None,
                expected_version: None,
                expected_revision: None,
                use_proxy: None,
                api_limit_count: None,
                api_limit_window_hours: None,
            })
            .expect("save search indexer")
            .indexer;
        let origin = OriginKey::from_url_str(&api_url).expect("origin");

        // 1. Queued search_indexers aborts cleanly when API key is rotated while waiting for permit.
        let held_permit = scheduler
            .acquire(&origin, None, Duration::from_secs(2), None, false)
            .await
            .expect("acquire permit");
        let search_task = tokio::spawn({
            let eng_c = Arc::clone(&eng);
            async move { eng_c.search_indexers("sample", None, 0, 10).await }
        });

        wait_for_waiter(&scheduler, &origin).await;

        let rotated = eng
            .save_indexer_atomic(IndexerFormInput {
                name: "generic_search_idx".into(),
                url: None,
                key_intent: IndexerKeyIntent::Replace("FAKE_SEARCH_KEY_V2".into()),
                submitted_masked_key: false,
                enabled: Some(true),
                categories: None,
                expected_version: None,
                expected_revision: None,
                use_proxy: None,
                api_limit_count: None,
                api_limit_window_hours: None,
            })
            .expect("rotate search indexer key")
            .indexer;
        assert!(rotated.credential_version > saved.credential_version);

        held_permit.finish_success();

        let search_resp = search_task.await.expect("search task join");
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "queued search must send strictly 0 outbound requests after credential rotation"
        );
        assert!(search_resp.items.is_empty());
        assert_eq!(search_resp.errors.len(), 1);
        assert_eq!(search_resp.errors[0].0, "generic_search_idx");
        assert!(
            search_resp.errors[0]
                .1
                .contains("Indexer configuration changed"),
            "unexpected search error: {}",
            search_resp.errors[0].1
        );
        assert_eq!(scheduler.active_permits_for(&origin), 0);
        assert_eq!(scheduler.waiter_count_for(&origin), 0);
        assert!(scheduler.remaining_cooldown(&origin).is_none());
        assert_eq!(scheduler.tracked_auth_scope_count(), 0);

        // 2. Queued test_indexer_config bound to saved credentials aborts if key is cleared while waiting.
        let held_permit_2 = scheduler
            .acquire(&origin, None, Duration::from_secs(2), None, false)
            .await
            .expect("acquire permit 2");
        let saved_for_test = rotated.clone();
        let test_task = tokio::spawn({
            let eng_c = Arc::clone(&eng);
            async move { eng_c.test_indexer_config(&saved_for_test).await }
        });

        wait_for_waiter(&scheduler, &origin).await;

        eng.save_indexer_atomic(IndexerFormInput {
            name: "generic_search_idx".into(),
            url: None,
            key_intent: IndexerKeyIntent::Clear,
            submitted_masked_key: false,
            enabled: Some(true),
            categories: None,
            expected_version: None,
            expected_revision: None,
            use_proxy: None,
            api_limit_count: None,
            api_limit_window_hours: None,
        })
        .expect("clear indexer key while test queued");

        held_permit_2.finish_success();

        let test_err = test_task
            .await
            .expect("test task join")
            .expect_err("bound test must abort after key clear");
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        assert!(
            test_err.contains("Indexer configuration changed"),
            "unexpected test error: {test_err}"
        );
        assert_eq!(scheduler.active_permits_for(&origin), 0);
        assert_eq!(scheduler.waiter_count_for(&origin), 0);

        srv_handle.abort();
    }
}
