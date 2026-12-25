use super::super::ingest::sanitize_log_filename;
use super::super::*;
use nzbrush_core::config::DEFAULT_INDEXER_API_LIMIT_WINDOW_HOURS;
use nzbrush_core::state::IndexerApiQuotaReservation;

struct TestQuotaAbortGuard {
    store: Arc<StateStore>,
    row_id: i64,
    request_dispatched: Arc<AtomicBool>,
}

impl Drop for TestQuotaAbortGuard {
    fn drop(&mut self) {
        if !self.request_dispatched.load(Ordering::Acquire) {
            let _ = self.store.release_indexer_api_call(self.row_id);
        }
    }
}

impl From<PoolPipelineTelemetry> for NntpPipelineDiagnostics {
    fn from(snap: PoolPipelineTelemetry) -> Self {
        Self {
            max_observed_effective_depth: snap.max_observed_effective_depth,
            worker_starved_wait_us: snap.worker_starved_wait_us,
            backpressure_active_us: snap.backpressure_active_us,
            max_first_byte_rtt_ewma_us: snap.max_first_byte_rtt_ewma_us,
            max_sojourn_ewma_us: snap.max_sojourn_ewma_us,
        }
    }
}

impl NzbEngine {
    pub fn diagnostics(&self) -> EngineDiagnostics {
        self.check_timed_pause_expiry();
        let m = &self.limiter.metrics;
        let expiry_warnings: Vec<String> = self
            .pool
            .check_expiry_alerts()
            .into_iter()
            .map(|(_, msg)| msg)
            .collect();
        let now_s = Timestamp::now().as_second();
        let pause_until_ts = self.pause_until.lock().map(|t| t.as_second());
        let pause_remaining_secs = pause_until_ts
            .map(|u| u.saturating_sub(now_s).max(0) as u64)
            .unwrap_or(0);
        let quota_bytes_used = self.quota_usage();
        EngineDiagnostics {
            global_paused: self.is_global_paused(),
            quota_bytes_used,
            pp_paused: self.pp_paused.load(Ordering::Relaxed),
            paused_categories: self.paused_categories.lock().iter().cloned().collect(),
            bandwidth_limit_bps: self.pool.speed_limit_bps(),
            active_connections: self.pool.active_connection_count(),
            total_bytes_downloaded: self.pool.total_bytes_downloaded.load(Ordering::Relaxed),
            total_retries: self.pool.total_retries.load(Ordering::Relaxed),
            current_cache_bytes: m.current_cache_bytes.load(Ordering::Relaxed),
            peak_cache_bytes: m.peak_cache_bytes.load(Ordering::Relaxed),
            disk_bytes_written: m.total_bytes_written.load(Ordering::Relaxed),
            disk_write_ops: m.total_write_ops.load(Ordering::Relaxed),
            disk_bytes_read: m.total_bytes_read.load(Ordering::Relaxed),
            disk_read_ops: m.total_read_ops.load(Ordering::Relaxed),
            quota_paused: self.quota_paused.load(Ordering::Relaxed),
            last_pause_reason: self.last_pause_reason.lock().clone().or_else(|| {
                if self.download_floor_paused.load(Ordering::Acquire) {
                    return Some("Insufficient free space in the download folder".into());
                }
                self.quota_paused
                    .load(Ordering::Relaxed)
                    .then(|| "Global download quota reached".into())
            }),
            pause_until_ts,
            pause_remaining_secs,
            current_bytes_per_sec: self.pool.current_bytes_per_sec(),
            expiry_warnings,
            article_buf_pool: nzbrush_core::storage::article_buf_pool_stats(),
            nntp_pipeline: NntpPipelineDiagnostics::from(self.pool.pipeline_telemetry_snapshot()),
        }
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
            NntpConnection::connect(&test_cfg, &cfg.nntp_network()),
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

    pub fn numbered_logs(&self, from: u64, count: usize) -> Vec<(u64, RuntimeLogEntry)> {
        if let Some(rt) = self.logging_runtime.lock().clone() {
            rt.numbered_logs(from, count)
        } else {
            self.local_logs.lock().numbered_logs(from, count)
        }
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
        let mut secrets = collect_config_secrets(&cfg);
        for u in feed.effective_uris() {
            secrets.extend(collect_url_secret_values(&u));
        }
        secrets.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        secrets.dedup();

        let (entries, raw_url_errors) = self
            .fetch_rss_feed_with_quota(&cfg, feed, true, false)
            .await;
        let url_errors: Vec<(String, String)> = raw_url_errors
            .into_iter()
            .map(|(u, e)| {
                (
                    scrub_secrets_in_text(&redact_url_secrets(&u), &secrets),
                    scrub_secrets_in_text(&e, &secrets),
                )
            })
            .collect();
        let existing = self.store.list_rss_items(&feed.name)?;
        let is_first_poll =
            !(self.store.is_rss_feed_initialized(&feed.name)? || !existing.is_empty());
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
        for mut entry in entries {
            let mut item_secrets = secrets.clone();
            item_secrets.extend(collect_url_secret_values(&entry.url));
            item_secrets.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
            item_secrets.dedup();

            let safe_guid = sanitize_upstream_field(&entry.guid, &item_secrets);
            let safe_url = scrub_secrets_in_text(&redact_url_secrets(&entry.url), &item_secrets);
            let safe_title = sanitize_upstream_field(&entry.title, &item_secrets);
            let safe_category = sanitize_upstream_field(&entry.category, &item_secrets);

            let prev_status = existing_by_guid
                .get(&safe_guid)
                .or_else(|| existing_by_guid.get(&entry.guid))
                .or_else(|| existing_by_url.get(&safe_url))
                .or_else(|| existing_by_url.get(&entry.url))
                .cloned();
            let eval = if feed.is_cart && feed.filters.is_empty() {
                crate::rss::RssEvalOutcome {
                    selection: Default::default(),
                    dupe_mode: None,
                    score_rule: None,
                    accepted: true,
                    matched_rule_index: None,
                    category: None,
                    pp: None,
                    script: None,
                    priority: None,
                    warnings: Vec::new(),
                }
            } else {
                entry.title = safe_title.clone();
                entry.category = safe_category.clone();
                crate::rss::evaluate_feed(&entry, feed, now)
            };
            let decision = if prev_status.as_deref() == Some("downloaded") && !feed.allow_duplicates
            {
                "downloaded"
            } else if prev_status.is_some() && !feed.allow_duplicates {
                "seen"
            } else if is_first_poll && feed.skip_first_poll() {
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
                    rss_category_source: feed.category_source,
                    rss_entry_cat: (!safe_category.trim().is_empty())
                        .then_some(safe_category.as_str()),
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
                guid: safe_guid,
                title: safe_title,
                size_bytes: entry.size_bytes,
                category: safe_category,
                pub_date: entry.pub_date,
                decision: decision.to_string(),
                matched_rule_index: eval.matched_rule_index,
                effective_category,
                effective_priority,
                effective_pp,
                effective_script,
                warnings: eval
                    .warnings
                    .into_iter()
                    .map(|w| scrub_secrets_in_text(&w, &item_secrets))
                    .collect(),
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
        let items = self.store.list_rss_items(feed_name)?;
        let prev = items.len();
        for it in items {
            if let Some(ref sec_ref) = it.url_secret_ref {
                let _ = self.secret_store.remove_secret(sec_ref);
            }
        }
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
        let mut targets = cfg
            .servers
            .iter()
            .filter(|s| s.host.eq_ignore_ascii_case(nntp_host) && s.port == nntp_port);
        let first = targets.next();
        let route = first.map_or(Ok(None), |server| {
            if targets.any(|s| s.use_proxy != server.use_proxy || s.proxy_name != server.proxy_name)
            {
                return Err("Servers at this address have different proxy settings");
            }
            cfg.proxy.nntp_override(server)
        });
        let proxy = route
            .as_ref()
            .ok()
            .and_then(Option::as_ref)
            .unwrap_or(&cfg.proxy);
        let direct = first.is_some_and(|s| !s.use_proxy);
        let nntp_bypassed = !nntp_host.is_empty() && is_no_proxy(nntp_host, &proxy.no_proxy);
        let nntp_route = if let Err(reason) = &route {
            serde_json::json!({"target":format!("{nntp_host}:{nntp_port}"),"mode":"error","proxy_url":null,"bypassed":false,"reason":reason})
        } else if direct || nntp_bypassed {
            serde_json::json!({
                "target": format!("{nntp_host}:{nntp_port}"),
                "mode": "direct",
                "proxy_url": serde_json::Value::Null,
                "bypassed": true,
                "reason": if direct {"Proxy disabled for this server"}else{"Matched configured no_proxy bypass rule"}
            })
        } else if let Some(socks) = proxy
            .socks5_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !nzbrush_core::config::has_http_scheme_prefix(s))
        {
            match nzbrush_core::config::validate_socks5_proxy_url(socks) {
                Ok(_) => serde_json::json!({
                    "target": format!("{nntp_host}:{nntp_port}"),
                    "mode": "socks5",
                    "proxy_url": redact_url_secrets(socks),
                    "bypassed": false,
                    "reason": "Explicit SOCKS5 proxy (remote DNS)"
                }),
                Err(err) => serde_json::json!({
                    "target": format!("{nntp_host}:{nntp_port}"),
                    "mode": "error",
                    "proxy_url": redact_url_secrets(socks),
                    "bypassed": false,
                    "reason": err
                }),
            }
        } else {
            use nzbrush_core::config::{
                validate_nntp_http_connect_proxy_url, NntpHttpConnectMode,
                NntpHttpConnectResolution,
            };
            match proxy.resolve_nntp_http_connect() {
                NntpHttpConnectResolution::UseProxy(pu) => {
                    match validate_nntp_http_connect_proxy_url(pu) {
                        Ok(_) => {
                            let reason = match proxy.nntp_over_http_connect {
                                NntpHttpConnectMode::Auto => {
                                    "Auto mode: routing NNTP over configured http:// proxy via HTTP CONNECT"
                                }
                                NntpHttpConnectMode::Enabled => {
                                    "nntp_over_http_connect enabled via http:// proxy"
                                }
                                NntpHttpConnectMode::Disabled => unreachable!(),
                            };
                            serde_json::json!({
                                "target": format!("{nntp_host}:{nntp_port}"),
                                "mode": "http_connect",
                                "proxy_url": redact_url_secrets(pu),
                                "bypassed": false,
                                "reason": reason
                            })
                        }
                        Err(err) => serde_json::json!({
                            "target": format!("{nntp_host}:{nntp_port}"),
                            "mode": "error",
                            "proxy_url": redact_url_secrets(pu),
                            "bypassed": false,
                            "reason": format!("Invalid NNTP HTTP CONNECT proxy URL: {err}")
                        }),
                    }
                }
                NntpHttpConnectResolution::UnsupportedAutoDirect(pu) => serde_json::json!({
                    "target": format!("{nntp_host}:{nntp_port}"),
                    "mode": "direct",
                    "proxy_url": serde_json::Value::Null,
                    "bypassed": false,
                    "reason": format!(
                        "Auto mode: proxy '{}' uses an unsupported scheme for NNTP HTTP CONNECT (only http:// proxy endpoints are supported); using direct NNTP",
                        redact_url_secrets(pu)
                    )
                }),
                NntpHttpConnectResolution::Direct => {
                    let reason = match proxy.nntp_over_http_connect {
                        NntpHttpConnectMode::Disabled => {
                            "Direct NNTP TCP/TLS (SOCKS5 unset and nntp_over_http_connect disabled)"
                        }
                        NntpHttpConnectMode::Auto => {
                            "Direct NNTP TCP/TLS (no SOCKS5 or HTTP/HTTPS proxy configured)"
                        }
                        NntpHttpConnectMode::Enabled => {
                            "nntp_over_http_connect enabled but no HTTP/HTTPS proxy URL configured"
                        }
                    };
                    serde_json::json!({
                        "target": format!("{nntp_host}:{nntp_port}"),
                        "mode": "direct",
                        "proxy_url": serde_json::Value::Null,
                        "bypassed": false,
                        "reason": reason
                    })
                }
            }
        };

        serde_json::json!({
            "saved_rules": {
                "socks5_url": cfg.proxy.socks5_url.as_deref().map(redact_url_secrets),
                "http_proxy": cfg.proxy.http_proxy.as_deref().map(redact_url_secrets),
                "https_proxy": cfg.proxy.https_proxy.as_deref().map(redact_url_secrets),
                "no_proxy": cfg.proxy.no_proxy,
                "nntp_over_http_connect": cfg.proxy.nntp_over_http_connect.as_str(),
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
        let res = self.test_indexer_config_detailed(idx).await?;
        Ok((res.items_found, res.latency_ms))
    }

    /// Test an indexer configuration without mutating saved config, returning detected Newznab
    /// capabilities (`t=caps`) when supported by the endpoint.
    pub async fn test_indexer_config_detailed(
        &self,
        idx: &IndexerConfig,
    ) -> std::result::Result<IndexerTestResult, String> {
        self.test_indexer_with_diagnostics(
            idx,
            &mut crate::indexer::IndexerTestDiagnostics::default(),
        )
        .await
    }

    pub async fn test_indexer_with_diagnostics(
        &self,
        idx: &IndexerConfig,
        trace: &mut crate::indexer::IndexerTestDiagnostics,
    ) -> std::result::Result<IndexerTestResult, String> {
        let started = std::time::Instant::now();
        let cfg = self.config_snapshot();
        *trace = crate::indexer::IndexerTestDiagnostics::default();
        let caps = self.run_test_probe(&cfg, idx, trace).await?.caps;
        // Reuse the original snapshot to enforce the same credential binding on
        // both requests, but acquire an independent quota reservation for each.
        *trace = crate::indexer::IndexerTestDiagnostics {
            search_probe: true,
            ..Default::default()
        };
        let mut result = self.run_test_probe(&cfg, idx, trace).await?;
        result.caps = caps;
        result.latency_ms = started.elapsed().as_millis() as u64;
        Ok(result)
    }

    async fn run_test_probe(
        &self,
        cfg: &nzbrush_core::config::Config,
        idx: &IndexerConfig,
        trace: &mut crate::indexer::IndexerTestDiagnostics,
    ) -> std::result::Result<IndexerTestResult, String> {
        trace.stage = crate::indexer::TestStage::Quota;
        let saved_match = if !idx.id.is_empty() {
            cfg.indexers.iter().find(|saved| saved.id == idx.id)
        } else {
            None
        };
        let bound_saved = saved_match.is_some_and(|saved| {
            !idx.api_key.is_empty()
                && saved.credential_version == idx.credential_version
                && saved.url == idx.url
                && saved.api_key == idx.api_key
        });

        let request_dispatched = Arc::new(AtomicBool::new(false));
        let _quota_guard = if let Some(live) = saved_match {
            let window_hours = live
                .api_limit_window_hours
                .unwrap_or(DEFAULT_INDEXER_API_LIMIT_WINDOW_HOURS);
            let now_secs = Timestamp::now().as_second();
            match self.store.try_reserve_indexer_api_call(
                &live.id,
                live.api_limit_count,
                window_hours,
                "test",
                now_secs,
            ) {
                Ok(IndexerApiQuotaReservation::Exceeded {
                    used,
                    limit,
                    window_hours,
                    retry_after_secs,
                }) => {
                    return Err(format!(
                        "API call limit reached ({used}/{limit} in {window_hours}h); retry after {retry_after_secs}s"
                    ));
                }
                Ok(IndexerApiQuotaReservation::Allowed { row_id, .. }) => {
                    Some(TestQuotaAbortGuard {
                        store: Arc::clone(&self.store),
                        row_id,
                        request_dispatched: Arc::clone(&request_dispatched),
                    })
                }
                Err(_) => {
                    tracing::warn!(
                        component = "indexer",
                        "Failed to reserve indexer API quota for connection test; proceeding without quota guard"
                    );
                    None
                }
            }
        } else {
            None
        };

        let base_pre_send_check: Option<PreSendCheck> = if bound_saved {
            let live_cfg = Arc::clone(&self.config);
            let shutdown = Arc::clone(&self.shutdown_requested);
            let expected_id = idx.id.clone();
            let expected_ver = idx.credential_version;
            let expected_url = idx.url.clone();
            let expected_key = idx.api_key.clone();
            Some(Arc::new(move || {
                if shutdown.load(Ordering::SeqCst) {
                    return Err("Test cancelled".to_string());
                }
                let cfg_guard = live_cfg.lock();
                match cfg_guard
                    .indexers
                    .iter()
                    .find(|cur| !cur.id.is_empty() && cur.id == expected_id)
                {
                    Some(cur)
                        if cur.credential_version == expected_ver
                            && cur.url == expected_url
                            && cur.api_key == expected_key =>
                    {
                        Ok(())
                    }
                    _ => Err(crate::fetch_source::MANAGED_INDEXER_CHANGED_MSG.to_string()),
                }
            }))
        } else {
            None
        };
        let pre_send_check: Option<PreSendCheck> = if _quota_guard.is_some() {
            let dispatched = Arc::clone(&request_dispatched);
            Some(Arc::new(move || {
                if let Some(ref check) = base_pre_send_check {
                    check()?;
                }
                dispatched.store(true, Ordering::Release);
                Ok(())
            }))
        } else {
            base_pre_send_check
        };
        crate::indexer::test_indexer_traced(
            cfg,
            idx,
            Some(self.http_scheduler.as_ref()),
            Some(&self.shutdown_notify),
            pre_send_check,
            trace,
        )
        .await
    }
}

#[cfg(test)]
mod control_diagnostics_tests {
    use super::*;

    #[test]
    fn diagnostics_exposes_article_buf_pool_and_nntp_pipeline_non_breaking() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = Config::with_base_dir(dir.path());
        let engine = NzbEngine::new(cfg).expect("engine");

        nzbrush_core::storage::release_article_buf(Vec::with_capacity(1024 * 1024));
        engine.pool.set_downstream_backpressure(true);
        engine.pool.set_downstream_backpressure(false);

        let diag = engine.diagnostics();
        assert!(diag.article_buf_pool.peak_retained_bytes >= 1024 * 1024);

        let json = serde_json::to_value(&diag).expect("serialize diagnostics");
        let pool_obj = json
            .get("article_buf_pool")
            .and_then(serde_json::Value::as_object)
            .expect("article_buf_pool object");
        for key in [
            "hits",
            "misses",
            "oversize_bypasses",
            "dropped_over_budget",
            "retained_bytes",
            "peak_retained_bytes",
        ] {
            assert!(pool_obj.contains_key(key), "missing article_buf_pool.{key}");
        }

        let pipe_obj = json
            .get("nntp_pipeline")
            .and_then(serde_json::Value::as_object)
            .expect("nntp_pipeline object");
        for key in [
            "max_observed_effective_depth",
            "worker_starved_wait_us",
            "backpressure_active_us",
            "max_first_byte_rtt_ewma_us",
            "max_sojourn_ewma_us",
        ] {
            assert!(pipe_obj.contains_key(key), "missing nntp_pipeline.{key}");
        }

        // Legacy diagnostic JSON without the new telemetry objects still deserializes cleanly.
        let mut legacy = json;
        let map = legacy.as_object_mut().expect("diagnostics map");
        map.remove("article_buf_pool");
        map.remove("nntp_pipeline");
        let parsed: EngineDiagnostics =
            serde_json::from_value(legacy).expect("deserialize legacy diagnostics");
        assert_eq!(parsed.article_buf_pool, ArticleBufPoolStats::default());
        assert_eq!(parsed.nntp_pipeline, NntpPipelineDiagnostics::default());
    }
}
