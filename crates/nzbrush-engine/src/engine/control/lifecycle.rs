use super::super::*;

impl NzbEngine {
    pub fn request_restart(&self) {
        tracing::info!(component = "engine", scope = "restart", "Restart requested");
        self.restart_requested.store(true, Ordering::SeqCst);
        self.request_shutdown();
        self.restart_notify.notify_waiters();
    }

    pub fn restart_requested(&self) -> bool {
        self.restart_requested.load(Ordering::SeqCst)
    }

    pub async fn wait_for_restart(&self) {
        let notified = self.restart_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.restart_requested.load(Ordering::SeqCst) {
            return;
        }
        notified.await;
    }

    pub async fn wait_restart_requested(&self) {
        self.wait_for_restart().await;
    }

    /// Signal all active download and post-processing workers to stop starting new work,
    /// flush their in-memory article cache to disk, commit pending SQLite updates, and exit cleanly.
    pub fn request_shutdown(&self) {
        tracing::info!(
            component = "engine",
            scope = "shutdown",
            active_downloads = self.active_download_workers.load(Ordering::SeqCst),
            active_postproc = self.active_postproc_workers.load(Ordering::SeqCst),
            "Graceful shutdown requested"
        );
        self.shutdown_requested.store(true, Ordering::SeqCst);
        self.wake.shutdown();
        for (_, c) in self.postproc_cancel.lock().values() {
            c.stop.store(true, Ordering::SeqCst);
        }
        self.stop_all_active_streams();
        self.persist_in_memory_clean_caches();
        self.notify_queue();
        self.shutdown_notify.notify_waiters();
    }

    /// Wait for either shutdown or restart, including a request made before this call.
    pub async fn wait_for_shutdown(&self) {
        let notified = self.shutdown_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if !self.is_shutdown_requested() {
            notified.await;
        }
    }

    fn has_active_workers(&self) -> bool {
        self.active_download_workers.load(Ordering::SeqCst) > 0
            || self.active_postproc_workers.load(Ordering::SeqCst) > 0
            || self.nntp_benchmark.running()
    }

    /// Wait up to `timeout` for all active download AND post-processing workers to finish
    /// flushing article cache, completing in-flight post-processing, and committing SQLite state
    /// after `request_shutdown()`.
    pub async fn wait_for_active_flush(&self, timeout: Duration) {
        let start = Instant::now();
        let deadline = start + timeout;
        let abort_after = (timeout / 2).max(Duration::from_millis(250));
        let mut escalated_abort = false;

        while self.has_active_workers() {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            if !escalated_abort
                && self.active_download_workers.load(Ordering::SeqCst) > 0
                && now.duration_since(start) >= abort_after
            {
                escalated_abort = true;
                tracing::warn!(
                    component = "engine",
                    scope = "shutdown",
                    active_downloads = self.active_download_workers.load(Ordering::SeqCst),
                    elapsed_ms = now.duration_since(start).as_millis() as u64,
                    "Escalating shutdown flush: aborting remaining active NNTP streams"
                );
                self.abort_all_active_streams();
            }
            let remaining = deadline.saturating_duration_since(now);
            let notified = self.flush_done_notify.notified();
            if !self.has_active_workers() {
                break;
            }
            let _ = tokio::time::timeout(remaining.min(Duration::from_millis(50)), notified).await;
        }
        if self.has_active_workers() {
            tracing::warn!(
                component = "engine",
                scope = "shutdown",
                active_downloads = self.active_download_workers.load(Ordering::SeqCst),
                active_postproc = self.active_postproc_workers.load(Ordering::SeqCst),
                elapsed_ms = start.elapsed().as_millis() as u64,
                "Shutdown flush timed out with active workers still running"
            );
        }
        // Persist any jobs that finished downloading into `pending_postproc` while shutting down.
        self.persist_in_memory_clean_caches();
        if crate::postproc::pending_async_gc_count() > 0 {
            let gc_budget = deadline
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(250));
            let _ = tokio::time::timeout(
                gc_budget,
                tokio::task::spawn_blocking(crate::postproc::flush_async_gc),
            )
            .await;
        }
    }

    pub async fn notify_https_warning(&self, message: &str) {
        let _ = self.record_warning("https", message);
        let cfg = self.config_snapshot();
        self.notifier
            .dispatch(
                &cfg,
                NotifyEvent::Warning,
                "NZBrush HTTPS",
                message,
                None,
                None,
            )
            .await;
    }

    /// Dispatch a daemon startup notification across configured channels.
    pub async fn notify_startup(&self) {
        let cfg = self.config_snapshot();
        self.notifier
            .dispatch(
                &cfg,
                NotifyEvent::Startup,
                "NZBrush Started",
                "NZBrush daemon started",
                None,
                None,
            )
            .await;
    }

    /// Dispatch the initial daemon shutdown notification (before flushing active workers).
    pub async fn notify_shutting_down(&self) {
        let cfg = self.config_snapshot();
        self.notifier
            .dispatch(
                &cfg,
                NotifyEvent::Shutdown,
                "NZBrush: Startup/Shutdown",
                "Shutting down",
                None,
                None,
            )
            .await;
    }

    /// Dispatch the final daemon shutdown notification (after active workers flush cleanly).
    pub async fn notify_shutdown(&self) {
        let cfg = self.config_snapshot();
        self.notifier
            .dispatch(
                &cfg,
                NotifyEvent::Shutdown,
                "NZBrush: Startup/Shutdown",
                "NZBrush shutdown finished",
                None,
                None,
            )
            .await;
    }

    // =========================================================================
    // Ingestion Entrypoints

    pub fn new(cfg: Config) -> Result<Arc<Self>> {
        Self::new_inner(
            cfg,
            None,
            Arc::new(OriginHttpScheduler::default()),
            None,
            None,
        )
    }

    /// Construct an engine bound to a TOML configuration path so runtime config mutations persist
    /// across restarts.
    pub fn with_config_path(cfg: Config, config_path: PathBuf) -> Result<Arc<Self>> {
        Self::with_config_path_and_listener_overrides(cfg, config_path, None, None)
    }

    /// Construct an engine bound to a TOML configuration path while keeping external CLI/env
    /// listener overrides separate from the persisted `Config` values.
    pub fn with_config_path_and_listener_overrides(
        cfg: Config,
        config_path: PathBuf,
        host_override: Option<String>,
        port_override: Option<u16>,
    ) -> Result<Arc<Self>> {
        Self::new_inner(
            cfg,
            Some(config_path),
            Arc::new(OriginHttpScheduler::default()),
            host_override,
            port_override,
        )
    }

    #[cfg(test)]
    pub fn new_with_http_scheduler(
        cfg: Config,
        http_scheduler: Arc<OriginHttpScheduler>,
    ) -> Result<Arc<Self>> {
        Self::new_inner(cfg, None, http_scheduler, None, None)
    }

    fn new_inner(
        mut cfg: Config,
        config_path: Option<PathBuf>,
        http_scheduler: Arc<OriginHttpScheduler>,
        host_override: Option<String>,
        port_override: Option<u16>,
    ) -> Result<Arc<Self>> {
        normalize_loaded_indexers(&mut cfg);
        // A one-shot queue action belongs to the running session, even when the
        // daemon was restarted before its queue drained.
        if !cfg.queue_complete_pers && config_path.is_some() {
            cfg.end_queue_script = None;
        }
        if cfg.rss_rate_secs.is_none()
            && cfg.rss_rate_mins < nzbrush_core::config::MIN_RECOMMENDED_RSS_RATE_MINS
        {
            tracing::warn!(
                component = "rss",
                rss_rate_mins = cfg.rss_rate_mins,
                recommended_min_mins = nzbrush_core::config::MIN_RECOMMENDED_RSS_RATE_MINS,
                "Configured rss_rate_mins is below the recommended minimum interval; preserving legacy setting"
            );
        }
        cfg.ensure_dirs()?;
        super::super::hard_links::recover(&cfg);
        let secret_store = Arc::new(SecretStore::open(&cfg.admin_dir)?);
        let resolved_secrets = resolve_config_secret_refs(&mut cfg, &secret_store)?;
        // Clean up any leftover upload temp files from an abrupt previous shutdown.
        let _ = std::fs::remove_dir_all(cfg.admin_dir.join("upload_tmp"));
        if cfg.bandwidth_limit_bps == 0 && cfg.bandwidth_max_bps > 0 {
            cfg.bandwidth_limit_bps = cfg.bandwidth_max_bps;
        }
        let db_path = cfg.admin_dir.join("nzbrush_state.db");
        let store = Arc::new(StateStore::open_with_secret_store(
            db_path,
            Arc::clone(&secret_store),
        )?);
        for w in &resolved_secrets.warnings {
            tracing::warn!(component = "config", "{w}");
            let _ = store.record_warning("WARNING", w);
        }
        if cfg.helpful_warnings {
            for warning in startup_advice(&cfg) {
                tracing::warn!(component = "config", "{warning}");
                let _ = store.record_warning("WARNING", warning);
            }
        }
        let persisted_stats = store.list_server_stats().unwrap_or_default();
        let pool = Arc::new(ProviderPool::new(
            cfg.servers
                .iter()
                .cloned()
                .map(|s| cfg.runtime_server(s))
                .collect(),
            cfg.nntp_network(),
            cfg.articles_per_request,
            cfg.max_art_tries,
            cfg.bandwidth_limit_bps,
            &persisted_stats,
        ));
        pool.sync_tuning(&cfg);
        let limiter = Arc::new(ResourceLimiter::new(
            cfg.article_cache_limit_bytes,
            cfg.max_inflight_articles,
            cfg.max_open_file_handles,
        ));

        let initial_open_handles = cfg.max_open_file_handles.max(4);
        let open_handles_sem = Arc::new(Semaphore::new(initial_open_handles));
        let initial_log_level = cfg.logging.clamped_log_level();
        let start_paused = cfg.start_paused;
        let wake = super::awake::Controller::new(cfg.keep_awake);
        let preserve = cfg.preserve_paused_state;
        let pause_on_post_processing = cfg.pause_on_post_processing;
        let startup_host = cfg.host.trim().to_string();
        let startup_port = cfg.port;
        let startup_tray_icon = cfg.tray_icon;
        let startup_ipv6_hosting = cfg.ipv6_hosting;
        let startup_https = cfg.https.clone();
        let startup_url_base = normalize_url_base_str(&cfg.url_base);

        let should_repersist_config = (resolved_secrets.had_plaintext_secrets
            || resolved_secrets.config_needs_repersist)
            && config_path.as_ref().is_some_and(|p| p.is_file());
        let invalidated_secret_refs = resolved_secrets.invalidated_secret_refs;

        let engine = Arc::new(Self {
            config: Arc::new(Mutex::new(cfg)),
            volume_lock: Mutex::new(()),
            config_write_lock: Mutex::new(()),
            config_path,
            secret_store,
            config_secret_refs: Mutex::new(resolved_secrets.tracked),
            notifier: Arc::new(Notifier::with_store(store.clone())),
            download_quota: Arc::new(quota::Ledger::load(&store)?),
            store,
            pool,
            limiter,
            faults: Arc::new(FaultInjector::new()),

            http_scheduler,
            watch_scanner: WatchScanner::new(),
            open_handles_sem,
            open_handles_capacity: AtomicUsize::new(initial_open_handles),
            startup_host,
            startup_port,
            startup_tray_icon,
            startup_ipv6_hosting,
            startup_https,
            startup_url_base,
            listener_overrides: Mutex::new(ListenerOverrides {
                host: host_override,
                port: port_override,
            }),
            pending_postproc: Mutex::new(HashMap::new()),
            active_postproc_par2: Mutex::new(HashMap::new()),
            clean_resume_cache: Mutex::new(HashMap::new()),
            clean_par2_cache: Mutex::new(HashMap::new()),
            paused_direct_unpack_cache: Mutex::new(HashMap::new()),
            queue_notify: Arc::new(tokio::sync::Notify::new()),
            config_revision: AtomicU64::new(0),
            auth_epoch: AtomicU64::new(0),
            ui_state_seq: AtomicU64::new(0),
            download_claim_lock: Mutex::new(()),
            active_download_ids: Mutex::new(HashSet::new()),
            nntp_benchmark: Default::default(),
            local_unpack_ids: Mutex::new(HashSet::new()),
            active_url_fetch_ids: Arc::new(Mutex::new(HashSet::new())),
            download_health: Mutex::new(HashMap::new()),
            direct_unpack_progress: Mutex::new(HashMap::new()),
            active_postproc_ids: Mutex::new(HashSet::new()),
            postproc_claim_lock: Mutex::new(()),
            next_postproc_claim_token: AtomicU64::new(1),
            publish_lock: Arc::new(Mutex::new(())),
            postproc_cancel: Mutex::new(HashMap::new()),
            pause_on_post_processing: AtomicBool::new(pause_on_post_processing),
            preserve_paused_state: AtomicBool::new(preserve),
            global_paused: AtomicBool::new(false),
            scan_paused: AtomicBool::new(false),
            scheduled_resume: Mutex::new(None),
            pp_paused: AtomicBool::new(false),
            download_floor_paused: AtomicBool::new(false),
            quota_paused: AtomicBool::new(false),
            paused_categories: TrackedStringSet::new(),
            paused_jobs: TrackedStringSet::new(),
            rpc_draining: TrackedStringSet::new(),
            cancelled_jobs: TrackedStringSet::new(),
            cancelled_del_files_jobs: Mutex::new(HashSet::new()),
            last_pause_reason: Mutex::new(None),
            pause_until: Mutex::new(None),
            provider_limit_backoff_until: Mutex::new(None),
            provider_auth_paused: AtomicBool::new(false),
            last_provider_pause_key: Mutex::new(None),
            recorded_provider_warnings: Mutex::new(HashSet::new()),
            pp_provider_paused_jobs: Mutex::new(HashSet::new()),
            deferred_jobs: Mutex::new(HashMap::new()),
            deferred_job_rounds: Mutex::new(HashMap::new()),
            log_level: AtomicU8::new(initial_log_level),
            local_logs: Mutex::new(nzbrush_core::logging::LogRing::default()),
            telemetry_ring: Mutex::new(TelemetryRing::default()),
            live_downloads: live_download::Registry::default(),
            logging_runtime: Mutex::new(None),
            download_dir_bench: Mutex::new(None),
            complete_dir_bench: Mutex::new(None),
            indexer_passwords: Mutex::new(HashMap::new()),
            retry_gate: Mutex::new(HashSet::new()),
            watch_scan_lock: tokio::sync::Mutex::new(()),
            auto_backup_lock: Mutex::new(admin::AutoBackupRunState::default()),
            restore_gate: RwLock::new(()),
            propagation_post_date_cache: Mutex::new(HashMap::new()),
            propagation_post_date_epoch: AtomicU64::new(0),
            propagation_post_date_warned: Mutex::new(HashSet::new()),
            queue_was_active: AtomicBool::new(false),
            completed_since_idle: AtomicUsize::new(0),
            processed_since_idle: AtomicUsize::new(0),
            restart_requested: AtomicBool::new(false),
            restart_notify: Arc::new(tokio::sync::Notify::new()),
            shutdown_requested: Arc::new(AtomicBool::new(false)),
            rpc_fetch_changed: tokio::sync::Notify::new(),
            shutdown_notify: Arc::new(tokio::sync::Notify::new()),
            scheduled_programs: Mutex::default(),
            drain_interrupt_notify: Arc::new(tokio::sync::Notify::new()),
            wake,
            active_rpc_edits: AtomicUsize::new(0),
            active_download_workers: AtomicUsize::new(0),
            active_postproc_workers: AtomicUsize::new(0),
            flush_done_notify: Arc::new(tokio::sync::Notify::new()),
            active_streams: Arc::new(Mutex::new(Vec::new())),
            stage_holds: Arc::new(AtomicUsize::new(0)),
            next_stream_id: AtomicU64::new(1),
            #[cfg(test)]
            retry_pre_apply_hook: Mutex::new(None),
            #[cfg(test)]
            propagation_post_date_post_query_hook: Mutex::new(None),
            #[cfg(test)]
            propagation_post_date_fail_query: AtomicBool::new(false),
            #[cfg(test)]
            direct_unpack_before_volume_hook: Mutex::new(None),
            #[cfg(test)]
            direct_unpack_after_volume_hook: Mutex::new(None),
            #[cfg(test)]
            direct_unpack_fed_log: Arc::new(Mutex::new(Vec::new())),
            #[cfg(test)]
            postproc_before_run_hook: Mutex::new(None),
            #[cfg(test)]
            postproc_claim_after_select_hook: Mutex::new(None),
            #[cfg(test)]
            pause_drain_grace: Mutex::new(None),
        });
        engine.update_quota(Timestamp::now, 0, false, true);

        let mut config_repersist_ok = true;
        if should_repersist_config {
            if let Err(e) = engine.persist_config() {
                config_repersist_ok = false;
                tracing::warn!(
                    component = "config",
                    error = %e,
                    "Failed persisting updated secret references to nzbrush.toml on startup"
                );
            }
        }
        for stale_ref in &invalidated_secret_refs {
            if let Err(e) = engine.secret_store.remove_secret(stale_ref) {
                tracing::warn!(
                    component = "config",
                    error = %e,
                    "Failed removing invalidated indexer secret reference from local secret store"
                );
            }
        }
        if config_repersist_ok {
            engine.prune_orphaned_secrets_on_startup();
        }

        // Replay manual state first so a scheduled resume while offline still takes effect.
        let changed = if preserve {
            engine
                .store
                .get_state_meta_i64("queue_pause_changed_at")?
                .unwrap_or(0)
        } else {
            0
        };
        if let Some(saved) = engine.store.get_state_meta_i64("queue_pause_until")? {
            if preserve && (saved == -1 || saved > Timestamp::now().as_second()) {
                if saved != -1 {
                    *engine.pause_until.lock() = Timestamp::from_second(saved).ok();
                }
                engine.global_paused.store(true, Ordering::SeqCst);
            } else if saved != 0 {
                engine.store.save_queue_pause(0, changed)?;
            }
        }

        // Apply startup schedule recomputation
        let startup_actions = {
            let c = engine.config.lock();
            nzbrush_core::schedule::startup_actions_after_pause(
                &c.schedules,
                Timestamp::now(),
                changed,
            )
        };
        if preserve
            && startup_actions.iter().any(|act| {
                matches!(
                    act,
                    ScheduleAction::PauseDownload | ScheduleAction::ResumeDownload
                )
            })
        {
            engine.store.save_queue_pause(0, 0)?;
        }
        for act in startup_actions {
            engine.apply_sync_schedule_action(&act);
        }

        // Explicit startup pause takes precedence over a past scheduled resume.
        if start_paused {
            *engine.pause_until.lock() = None;
            engine.global_paused.store(true, Ordering::SeqCst);
        }
        Ok(engine)
    }

    /// Conservatively prune `SecretStore` entries that are referenced by neither persisted
    /// `nzbrush.toml` (nor sibling `.bak` copies / live `config_secret_refs`) nor any SQLite table.
    /// Aborts without touching `SecretStore` if config or SQLite cannot be read cleanly.
    fn prune_orphaned_secrets_on_startup(&self) {
        let Some(ref cfg_path) = self.config_path else {
            return;
        };
        let mut live_refs: HashSet<String> = self.config_secret_refs.lock().all_refs().clone();
        if cfg_path.exists() {
            let Ok(raw_toml) = std::fs::read_to_string(cfg_path) else {
                return;
            };
            live_refs.extend(collect_config_secret_refs(&raw_toml));
        }
        let bak_path = PathBuf::from(format!("{}.bak", cfg_path.display()));
        if bak_path.exists() {
            let Ok(bak_toml) = std::fs::read_to_string(&bak_path) else {
                return;
            };
            live_refs.extend(collect_config_secret_refs(&bak_toml));
        }
        let Ok(db_refs) = self.store.collect_all_referenced_secret_refs() else {
            return;
        };
        live_refs.extend(db_refs);
        match self.secret_store.prune_unreferenced_secrets(&live_refs) {
            Ok(pruned) if pruned > 0 => {
                tracing::info!(
                    component = "security",
                    pruned,
                    "Pruned orphaned SecretStore entries on startup"
                );
            }
            Ok(_) => {}
            Err(e) => {
                tracing::warn!(
                    component = "security",
                    error = %e,
                    "Failed pruning orphaned SecretStore entries on startup"
                );
            }
        }
    }

    pub(in crate::engine) fn apply_sync_schedule_action(&self, action: &ScheduleAction) {
        match action {
            ScheduleAction::PauseDownload => {
                let mut timer = self.user_pause_timer();
                *timer = None;
                self.global_paused.store(true, Ordering::SeqCst);
                drop(timer);
                self.drain_interrupt_notify.notify_waiters();
            }
            ScheduleAction::ResumeDownload => {
                let mut timer = self.user_pause_timer();
                *timer = None;
                self.global_paused.store(false, Ordering::SeqCst);
                drop(timer);
                self.notify_queue();
            }
            ScheduleAction::PausePostProc => self.set_pause_flag(&self.pp_paused, true),
            ScheduleAction::ResumePostProc => {
                self.set_pause_flag(&self.pp_paused, false);
                self.notify_queue();
            }
            ScheduleAction::SpeedLimit { bps } => self.set_speed_limit(*bps),
            ScheduleAction::EnableServer { server } => {
                self.pool.set_server_enabled(server, true);
                self.provider_auth_paused.store(false, Ordering::SeqCst);
                *self.provider_limit_backoff_until.lock() = None;
                *self.last_provider_pause_key.lock() = None;
                self.recorded_provider_warnings.lock().clear();
                self.pp_provider_paused_jobs.lock().clear();
                self.deferred_jobs.lock().clear();
                self.deferred_job_rounds.lock().clear();
                tracing::info!(
                    component = "schedule",
                    server = %server,
                    scope = "server",
                    "Enabled NNTP server via schedule"
                );
                self.notify_queue();
            }
            ScheduleAction::DisableServer { server } => {
                self.pool.set_server_enabled(server, false);
                tracing::info!(
                    component = "schedule",
                    server = %server,
                    scope = "server",
                    "Disabled NNTP server via schedule"
                );
            }
            ScheduleAction::PauseCategory { category } => self.pause_category(category),
            ScheduleAction::ResumeCategory { category } => self.resume_category(category),
            ScheduleAction::SetPriority { category, priority } => {
                if let Ok(jobs) = self.store.list_active_jobs() {
                    for j in jobs {
                        if j.category.eq_ignore_ascii_case(category) {
                            let _ = self.change_job_priority(&j.nzo_id, *priority);
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

/// Advisory checks only. Never open special files or log configured paths.
fn startup_advice(cfg: &Config) -> Vec<&'static str> {
    let mut advice = Vec::new();
    if let Some(path) = &cfg.password_file {
        match path.metadata() {
            Ok(meta) if meta.is_file() => {
                if meta.len() > 1024 * 1024 {
                    advice.push("The password file exceeds 1 MiB. Large password lists can slow archive processing.");
                } else if meta.len() == 0 {
                    advice.push("The configured password file is empty.");
                }
            }
            _ => advice.push(
                "The configured password file is missing, inaccessible or not a regular file.",
            ),
        }
    }
    if let (Some(watch), Some(backup)) = (&cfg.watch_dir, &cfg.nzb_backup_dir) {
        if let (Ok(watch), Ok(backup)) = (watch.canonicalize(), backup.canonicalize()) {
            if backup.starts_with(watch) {
                advice.push("The NZB backup directory is inside the watch directory. Backups may be queued again.");
            }
        }
    }
    advice
}
