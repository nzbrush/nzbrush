use super::*;

impl NzbEngine {
    // ── StateStore facade ──────────────────────────────────────────────────────

    pub fn rpc_job_refs(&self, jobs: &[String]) -> Result<Vec<nzbrush_core::state::RpcJobRef>> {
        self.store.rpc_job_refs(jobs)
    }
    pub fn rpc_append_id(&self, job: &str, drone: Option<&str>) -> Result<i32> {
        self.store.rpc_append_id(job, drone)
    }

    pub fn get_job(&self, nzo_id: &str) -> Result<Option<JobRecord>> {
        self.store.get_job(nzo_id)
    }

    pub fn published_output_page(&self, id: &str, start: u32) -> Result<(Vec<String>, bool)> {
        let mut files = self.store.published_outputs(id, start)?;
        let more = files.len() > 100;
        files.truncate(100);
        Ok((files, more))
    }

    /// Verified segments still present, total segments, and whether all files are intact.
    pub fn retained_download_progress(&self, job: &JobRecord) -> Result<(usize, usize, bool)> {
        let mut retained = 0;
        let mut total = 0;
        let stats = self.store.get_job_file_segment_summaries(&job.nzo_id)?;
        let mut complete = true;
        let safe_dir = job.work_dir.symlink_metadata().is_ok_and(|m| m.is_dir());
        for f in self
            .get_job_files(&job.nzo_id)?
            .into_iter()
            .filter(|f| !f.deleted && !f.is_par2_recovery)
        {
            let Some(s) = stats.get(&f.file_index) else {
                complete = false;
                continue;
            };
            total += s.total_count;
            let path = std::path::Path::new(&f.filename);
            let meta = if safe_dir
                && matches!(
                    path.components().next(),
                    Some(std::path::Component::Normal(_))
                )
                && path.components().count() == 1
            {
                job.work_dir
                    .join(path)
                    .symlink_metadata()
                    .ok()
                    .filter(|m| m.is_file() && m.len() > 0)
            } else {
                None
            };
            if let Some(m) = meta {
                retained += s.verified_count;
                complete &= f.completed
                    && s.total_count > 0
                    && s.total_count == s.verified_count
                    && f.actual_total_size.is_none_or(|n| m.len() == n);
            } else {
                complete = false;
            }
        }
        Ok((retained, total, complete))
    }

    pub fn update_job_record(&self, job: &JobRecord) -> Result<()> {
        self.store.update_job(job)
    }

    pub fn rpc_file_ids(&self, key: &str) -> Result<Vec<(i32, usize, bool)>> {
        self.store.rpc_file_ids(key)
    }

    pub fn get_job_files(&self, nzo_id: &str) -> Result<Vec<JobFileRecord>> {
        self.store.get_job_files(nzo_id)
    }

    pub fn update_job_file_meta(
        &self,
        nzo_id: &str,
        file_index: usize,
        actual_total_size: Option<u64>,
        declared_crc32: Option<u32>,
        completed: bool,
    ) -> Result<()> {
        self.store.update_job_file_meta(
            nzo_id,
            file_index,
            actual_total_size,
            declared_crc32,
            completed,
        )
    }

    pub fn get_file_segments(
        &self,
        nzo_id: &str,
        file_index: usize,
    ) -> Result<Vec<JobSegmentRecord>> {
        self.store.get_file_segments(nzo_id, file_index)
    }

    pub fn mark_segments_verified_batch(
        &self,
        nzo_id: &str,
        file_index: usize,
        updates: &[(u32, u64, u64, u32)],
        delta_job_bytes: u64,
    ) -> Result<()> {
        self.store
            .mark_segments_verified_batch(nzo_id, file_index, updates, delta_job_bytes)
    }

    pub fn history_page(
        &self,
        archived: Option<bool>,
        filter: &nzbrush_core::state::HistoryFilter,
        excluded: &[String],
        start: usize,
        limit: usize,
        now: i64,
    ) -> Result<nzbrush_core::state::HistoryPage> {
        self.store
            .history_page(archived, filter, excluded, start, limit, now)
    }

    pub fn recent_history_page(
        &self,
        include_archived: bool,
        start: usize,
        limit: usize,
        now: i64,
    ) -> Result<(Vec<HistoryRecord>, nzbrush_core::state::HistoryTotals)> {
        self.store
            .recent_history_page(include_archived, start, limit, now)
    }

    pub fn list_all_history(&self) -> Result<Vec<HistoryRecord>> {
        self.store.list_all_history()
    }

    pub fn list_history(
        &self,
        archived: bool,
        failed_only: bool,
        category: Option<&str>,
        search: Option<&str>,
    ) -> Result<Vec<HistoryRecord>> {
        self.store
            .list_history(archived, failed_only, category, search)
    }

    pub fn history_timeline(
        &self,
        id: &str,
    ) -> Result<Option<nzbrush_core::state::JobPerfTelemetry>> {
        self.store.history_timeline(id)
    }

    pub fn get_history_item(&self, nzo_id: &str) -> Result<Option<HistoryRecord>> {
        self.store.get_history_item(nzo_id)
    }

    pub fn upsert_history_record(&self, rec: &HistoryRecord) -> Result<()> {
        self.store.upsert_history(rec)
    }

    pub fn mark_history_completed(&self, ids: &[&str]) -> Result<(usize, usize)> {
        let result = self.store.mark_history_completed(ids)?;
        if result.0 != 0 {
            self.notify_queue();
        }
        Ok(result)
    }

    pub fn archive_history_item(&self, nzo_id: &str, archived: bool) -> Result<bool> {
        self.store.archive_history_item(nzo_id, archived)
    }

    pub fn purge_history(&self) -> Result<usize> {
        let _gate = self.restore_gate.read();
        let n = self.store.purge_history()?;
        self.sweep_rpc_retired()?;
        Ok(n)
    }

    pub fn record_warning(&self, kind: &str, text: &str) -> Result<()> {
        let secrets = collect_config_secrets(&self.config_snapshot());
        let clean = scrub_secrets_in_text(text, &secrets);
        self.store.record_warning(kind, &clean)?;
        if kind.eq_ignore_ascii_case("ERROR") {
            tracing::error!(component = "warnings", "{clean}");
        } else {
            tracing::warn!(component = "warnings", "{clean}");
        }
        Ok(())
    }

    pub fn list_warnings(&self) -> Result<Vec<WarningEntry>> {
        self.store.list_warnings()
    }

    pub fn clear_warnings(&self) -> Result<()> {
        self.store.clear_warnings()
    }

    pub fn insert_script_log(&self, rec: &ScriptLogRecord) -> Result<()> {
        self.store.insert_script_log(rec)
    }

    pub fn get_script_logs(&self, nzo_id: &str) -> Result<Vec<ScriptLogRecord>> {
        self.store.get_script_logs(nzo_id)
    }

    pub fn get_last_script_line(&self, nzo_id: &str) -> Result<String> {
        self.store.get_last_script_line(nzo_id)
    }

    pub fn list_rss_items(&self, feed_name: &str) -> Result<Vec<RssItemRecord>> {
        self.store.list_rss_items(feed_name)
    }

    pub fn state_db_path(&self) -> &Path {
        self.store.db_path()
    }

    pub fn sqlite_storage_metrics(&self) -> Result<nzbrush_core::state::SqliteStorageMetrics> {
        self.store.sqlite_storage_metrics()
    }

    // ── NNTP provider pool facade ──────────────────────────────────────────────

    pub fn server_stats(&self) -> Vec<ServerStatsRecord> {
        self.pool.all_stats()
    }

    pub fn server_runtime_metrics(&self) -> HashMap<String, (usize, usize, u64)> {
        self.pool.server_runtime_metrics()
    }

    /// Capture one point-in-time throughput and provider-health sample into the bounded
    /// 15-minute in-memory telemetry ring buffer.
    pub fn record_telemetry_sample(&self) {
        let ts = Timestamp::now().as_second();
        let now = Instant::now();
        let download_counter = self.pool.total_bytes_downloaded.load(Ordering::Relaxed);
        let download_bps = {
            let bps = self.pool.current_bytes_per_sec();
            if bps.is_finite() && bps > 0.0 {
                bps.round() as u64
            } else {
                0
            }
        };
        let disk_bytes_written = self
            .limiter
            .metrics
            .total_bytes_written
            .load(Ordering::Relaxed);
        let active_conns = u32::try_from(self.pool.active_connection_count()).unwrap_or(u32::MAX);
        let stats_by_name: HashMap<String, ServerStatsRecord> = self
            .server_stats()
            .into_iter()
            .map(|s| (s.server_name.clone(), s))
            .collect();
        let live_by_name = self.server_runtime_metrics();
        let server_names: Vec<String> = self
            .config
            .lock()
            .servers
            .iter()
            .map(|s| s.name.clone())
            .collect();
        let providers_input: Vec<telemetry_ring::ProviderSampleInput> = server_names
            .into_iter()
            .map(|name| {
                let (active, _, bps) = live_by_name.get(&name).copied().unwrap_or((0, 0, 0));
                let (articles_tried, articles_failed) = stats_by_name
                    .get(&name)
                    .map(|s| (s.articles_tried, s.articles_failed))
                    .unwrap_or((0, 0));
                telemetry_ring::ProviderSampleInput {
                    name,
                    bps,
                    active_conns: u32::try_from(active).unwrap_or(u32::MAX),
                    articles_tried,
                    articles_failed,
                }
            })
            .collect();
        self.telemetry_ring.lock().record_with_totals(
            ts,
            now,
            (download_bps, download_counter),
            disk_bytes_written,
            active_conns,
            &providers_input,
        );
    }

    /// Return the chronological snapshot of recent telemetry samples (up to 180 entries / 15m).
    pub fn telemetry_history(&self) -> Vec<TelemetrySample> {
        self.telemetry_ring.lock().samples()
    }

    pub fn custom_volume_baseline(&self, name: &str) -> Result<(i64, u64)> {
        let since = self
            .store
            .get_state_meta_i64(&format!("rpc_reset:{name}"))?
            .unwrap_or_default();
        let base = self
            .store
            .get_state_meta_i64(&format!("rpc_volume:{name}"))?
            .unwrap_or_default()
            .max(0) as u64;
        Ok((since, base))
    }

    pub fn reset_custom_volumes(&self, values: &[(String, u64)], now: i64) -> Result<()> {
        self.store.rpc_reset_volumes(values, now)
    }

    /// Serialize custom snapshots with full counter resets across both APIs.
    pub fn volume_guard(&self) -> impl Drop + '_ {
        self.volume_lock.lock()
    }

    /// Reset runtime statistics for one named server or all servers and persist the reset
    /// snapshot into the state store atomically.
    pub fn reset_server_stats(
        &self,
        server_name: Option<&str>,
        scope: &str,
    ) -> Vec<ServerStatsRecord> {
        let _guard = self.volume_guard();
        let updated = self.pool.reset_server_stats(server_name, scope);
        let mut reset = Vec::new();
        if !matches!(scope, "day" | "week" | "month") {
            for stat in &updated {
                if server_name.is_none_or(|name| name == stat.server_name) {
                    reset.push((stat.server_name.clone(), 0));
                }
            }
            // The aggregate counter includes the cleared server. Restart that
            // window too, without touching other servers' individual windows.
            if !reset.is_empty() {
                let retained = updated
                    .iter()
                    .filter(|s| server_name.is_some_and(|n| n != s.server_name))
                    .fold(0u64, |n, s| n.saturating_add(s.bytes_total));
                reset.push((String::new(), retained));
            }
        }
        if let Err(err) =
            self.store
                .save_server_reset(&updated, &reset, Timestamp::now().as_second())
        {
            tracing::warn!(%err,"Could not persist server counter reset");
        }
        updated
    }

    pub async fn disconnect_idle_connections(&self) {
        self.pool.disconnect_idle().await;
    }

    pub fn set_connection_limit_backoff_base(&self, base: Duration) {
        self.pool.set_connection_limit_backoff_base(base);
    }

    pub fn provider_success_epoch(&self, server_name: &str) -> u64 {
        self.pool.provider_success_epoch(server_name)
    }

    pub fn clear_provider_backoff_for_server(&self, server_name: &str) {
        self.pool.clear_provider_backoff_for_server(server_name);
    }

    pub fn next_escalated_pause_for_server_name(&self, server_name: &str) -> (u64, bool, u64) {
        self.pool.next_escalated_pause_for_server_name(server_name)
    }

    // ── Runtime speed, notices, and logging facade ─────────────────────────────

    pub fn current_bytes_per_sec(&self) -> f64 {
        self.pool.current_bytes_per_sec()
    }

    /// Format remaining bytes into `HH:MM:SS` ETA string using live download speed.
    pub fn format_timeleft(&self, bytes_left: u64) -> String {
        let bps = self.pool.current_bytes_per_sec();
        if bytes_left == 0 || bps < 1.0 {
            return "0:00:00".to_string();
        }
        let secs = ((bytes_left as f64) / bps).ceil() as u64;
        let h = secs / 3600;
        let m = (secs % 3600) / 60;
        let s = secs % 60;
        format!("{h}:{m:02}:{s:02}")
    }

    pub fn notification_records(&self) -> Vec<NotificationDeliveryRecord> {
        self.notifier.records()
    }

    /// Receive every notification the engine dispatches from now on (see [`Notifier::subscribe`]).
    pub fn subscribe_notices(&self) -> tokio::sync::broadcast::Receiver<Notice> {
        self.notifier.subscribe()
    }

    /// Attach the shared process-wide [`LoggingRuntime`] (used by `nzbrush-host::serve`).
    pub fn attach_logging_runtime(&self, runtime: Arc<LoggingRuntime>) {
        self.log_level.store(runtime.level(), Ordering::Relaxed);
        *self.logging_runtime.lock() = Some(runtime);
    }

    /// Re-apply `[logging]` settings from the current config live (filter level, format, file rotation).
    pub fn apply_logging_config(&self) {
        let cfg = self.config_snapshot();
        let clamped = cfg.logging.clamped_log_level();
        self.log_level.store(clamped, Ordering::Relaxed);
        let log_dir = cfg.effective_log_dir();
        if cfg.logging.log_to_file {
            let _ = std::fs::create_dir_all(&log_dir);
        }
        if let Some(rt) = self.logging_runtime.lock().clone() {
            rt.apply_config(&cfg.logging, log_dir, false);
        }
    }

    /// Human-readable description of active log sinks for API status/get_logs.
    pub fn log_output_mode(&self) -> String {
        if let Some(rt) = self.logging_runtime.lock().as_ref() {
            rt.output_mode_label()
        } else {
            let cfg = self.config_snapshot();
            if cfg.logging.log_to_file {
                "rotating file + in-memory ring buffer".to_string()
            } else {
                "in-memory ring buffer".to_string()
            }
        }
    }

    pub fn record_log(&self, level: u8, component: &str, message: &str) {
        if self.logging_runtime.lock().is_some() {
            match level {
                0 => tracing::warn!(component = %component, "{message}"),
                1 => tracing::info!(component = %component, "{message}"),
                2 => tracing::debug!(component = %component, "{message}"),
                _ => tracing::trace!(component = %component, "{message}"),
            }
            return;
        }
        if level > self.log_level.load(Ordering::Relaxed) {
            return;
        }
        let now = Timestamp::now();
        self.local_logs.lock().push(RuntimeLogEntry {
            time: now.as_second(),
            time_ms: now.as_millisecond(),
            level,
            level_name: log_level_name(level).to_string(),
            component: component.to_string(),
            nzo_id: None,
            server: None,
            message: nzbrush_core::logging::redact_log_message(message),
        });
    }
}
