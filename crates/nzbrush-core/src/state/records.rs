use super::sql::{
    build_orphan_job_record, db_err, delete_clean_restart_rows, query_file_crc_flags, query_rows,
    resolve_safe_backup_dest, row_to_clean_restart_file, row_to_history, row_to_rss_item,
    row_to_script_log, row_to_server_stats, row_to_warning, row_to_watch_file_state,
    run_sqlite_backup, HISTORY_SELECT_COLS, UPSERT_SERVER_STATS_SQL,
};
use super::*;

impl StateStore {
    pub fn download_quota(&self) -> Result<(i64, u64, bool)> {
        self.read_conn()
            .query_row(
                "SELECT COALESCE((SELECT value FROM state_meta WHERE key='download_window'),0),
                        COALESCE((SELECT value FROM state_meta WHERE key='download_bytes'),0),
                        COALESCE((SELECT value FROM state_meta WHERE key='download_exhausted'),0)",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .map_err(db_err)
    }

    pub fn save_download_quota(&self, window: i64, used: u64, exhausted: bool) -> Result<()> {
        self.conn
            .lock()
            .execute(
                "INSERT OR REPLACE INTO state_meta(key,value)
             VALUES ('download_window',?1),('download_bytes',?2),('download_exhausted',?3)",
                params![window, used, exhausted],
            )
            .map_err(db_err)?;
        Ok(())
    }

    /// Current `last_history_update` value (see the `state_meta` triggers).
    pub fn history_update_seq(&self) -> Result<i64> {
        let conn = self.read_conn();
        conn.query_row(
            "SELECT value FROM state_meta WHERE key = 'history_update'",
            [],
            |r| r.get(0),
        )
        .map_err(db_err)
    }

    /// Advance `last_history_update` for History changes that have no row write of their
    /// own, such as a waiting job being claimed by, or released from, a PP worker.
    pub fn bump_history_update(&self) -> Result<i64> {
        let conn = self.conn.lock();
        conn.query_row(
            "UPDATE state_meta SET value = value + 1 WHERE key = 'history_update'
             RETURNING value",
            [],
            |r| r.get(0),
        )
        .map_err(db_err)
    }

    pub fn upsert_history(&self, rec: &HistoryRecord) -> Result<()> {
        let mut reclaim_candidates = Vec::new();
        {
            let conn = self.conn.lock();
            let existing_hist: Option<(Option<String>, Option<String>)> = conn
                .query_row(
                    "SELECT password, failure_url FROM history WHERE nzo_id = ?1",
                    params![rec.nzo_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(db_err)?;
            let existing_hist_pw = existing_hist.as_ref().and_then(|(pw, _)| pw.as_deref());
            if let Some(old_fu) = existing_hist.as_ref().and_then(|(_, fu)| fu.as_deref()) {
                if is_secret_ref(old_fu) && rec.failure_url.as_deref() != Some(old_fu) {
                    reclaim_candidates.push(old_fu.to_string());
                }
            }
            let job_pw: Option<String> = if existing_hist_pw.is_none() {
                conn.query_row(
                    "SELECT password FROM jobs WHERE nzo_id = ?1",
                    params![rec.nzo_id],
                    |r| r.get::<_, Option<String>>(0),
                )
                .optional()
                .map_err(db_err)?
                .flatten()
            } else {
                None
            };
            let reuse_ref = existing_hist_pw.or(job_pw.as_deref());
            let mut ignored_reclaim = Vec::new();
            let protected_pw = secret_lifecycle::protect_password_reusing(
                self.secret_store.as_deref(),
                reuse_ref,
                rec.password.as_deref(),
                &mut ignored_reclaim,
            )?;
            if let Some(old_hpw) = existing_hist_pw {
                if is_secret_ref(old_hpw) && protected_pw.as_deref() != Some(old_hpw) {
                    reclaim_candidates.push(old_hpw.to_string());
                }
            }
            let stage_log_json =
                serde_json::to_string(&rec.stage_log).unwrap_or_else(|_| "[]".into());
            let perf_json = rec
                .perf_telemetry
                .as_ref()
                .and_then(|p| serde_json::to_string(p).ok())
                .unwrap_or_default();
            let stage_timings_json: Option<String> = rec
                .stage_timings
                .as_ref()
                .and_then(|t| serde_json::to_string(t).ok());
            conn.execute(
                r#"
                INSERT OR REPLACE INTO history (
                    nzo_id, name, nzb_name, category, pp, script, status, fail_message,
                    bytes, storage, path, completed, download_time, postproc_time,
                    archived, stage_log_json, retry_count, password, failure_url, content_hash,
                    perf_json, stage_timings_json
                ) VALUES (
                    ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8,
                    ?9, ?10, ?11, ?12, ?13, ?14,
                    ?15, ?16, ?17, ?18, ?19, ?20,
                    ?21, ?22
                )
                "#,
                params![
                    rec.nzo_id,
                    rec.name,
                    rec.nzb_name,
                    rec.category,
                    rec.pp,
                    rec.script,
                    rec.status,
                    rec.fail_message,
                    rec.bytes as i64,
                    rec.storage,
                    rec.path,
                    rec.completed,
                    rec.download_time as i64,
                    rec.postproc_time as i64,
                    rec.archived as i32,
                    stage_log_json,
                    rec.retry_count as i64,
                    protected_pw,
                    rec.failure_url,
                    rec.content_hash,
                    perf_json,
                    stage_timings_json,
                ],
            )
            .map_err(db_err)?;
        }
        self.reclaim_unreferenced_secret_refs(&reclaim_candidates);
        Ok(())
    }

    /// Read the aggregate and its page from one snapshot. The covering index supplies
    /// timestamps and sizes without fetching or decoding the off-page stage logs.
    pub fn recent_history_page(
        &self,
        include_archived: bool,
        start: usize,
        limit: usize,
        now: i64,
    ) -> Result<(Vec<HistoryRecord>, HistoryTotals)> {
        let page = self.history_page(
            (!include_archived).then_some(false),
            &HistoryFilter::default(),
            &[],
            start,
            limit,
            now,
        )?;
        Ok((page.rows, page.totals))
    }

    pub fn list_all_history(&self) -> Result<Vec<HistoryRecord>> {
        let sql =
            format!("SELECT {HISTORY_SELECT_COLS} FROM history ORDER BY completed DESC, nzo_id");
        let rows = query_rows(&self.read_conn(), &sql, [], row_to_history)?;
        Ok(rows.into_iter().map(|h| self.resolve_history(h)).collect())
    }

    pub fn list_history(
        &self,
        archived: bool,
        failed_only: bool,
        category: Option<&str>,
        search: Option<&str>,
    ) -> Result<Vec<HistoryRecord>> {
        let conn = self.read_conn();
        let sql = format!(
            "SELECT {HISTORY_SELECT_COLS} FROM history WHERE archived = ?1 ORDER BY completed DESC, nzo_id"
        );
        let rows = query_rows(&conn, &sql, params![archived as i32], row_to_history)?;
        let search_lower = search
            .filter(|q| !q.is_empty())
            .map(str::to_ascii_lowercase);
        let mut out = Vec::with_capacity(rows.len());
        for rec in rows {
            if failed_only && rec.status != "Failed" {
                continue;
            }
            if let Some(cat) = category {
                if !cat.is_empty() && cat != "*" && !rec.category.eq_ignore_ascii_case(cat) {
                    continue;
                }
            }
            if let Some(ref q) = search_lower {
                if !rec.name.to_ascii_lowercase().contains(q) {
                    continue;
                }
            }
            out.push(self.resolve_history(rec));
        }
        Ok(out)
    }

    pub fn get_history_item(&self, nzo_id: &str) -> Result<Option<HistoryRecord>> {
        let conn = self.read_conn();
        let sql = format!("SELECT {HISTORY_SELECT_COLS} FROM history WHERE nzo_id = ?1");
        let rec = conn
            .query_row(&sql, params![nzo_id], row_to_history)
            .optional()
            .map_err(db_err)?;
        Ok(rec.map(|h| self.resolve_history(h)))
    }

    pub fn archive_history_item(&self, nzo_id: &str, archived: bool) -> Result<bool> {
        let conn = self.conn.lock();
        let n = conn
            .execute(
                "UPDATE history SET archived = ?2 WHERE nzo_id = ?1",
                params![nzo_id, archived as i32],
            )
            .map_err(db_err)?;
        Ok(n > 0)
    }

    pub fn delete_history_item(&self, nzo_id: &str) -> Result<bool> {
        let mut reclaim_candidates = Vec::new();
        let deleted = {
            let conn = self.conn.lock();
            let tx = conn.unchecked_transaction().map_err(db_err)?;
            let n = self.delete_history_on_conn(&tx, nzo_id, &mut reclaim_candidates)?;
            tx.commit().map_err(db_err)?;
            n > 0
        };
        if deleted {
            self.reclaim_unreferenced_secret_refs(&reclaim_candidates);
        }
        Ok(deleted)
    }

    fn delete_history_on_conn(
        &self,
        tx: &Connection,
        nzo_id: &str,
        reclaim_candidates: &mut Vec<String>,
    ) -> Result<usize> {
        if self.secret_store.is_some() {
            secret_lifecycle::collect_history_secret_refs_on_conn(tx, nzo_id, reclaim_candidates)?;
        }
        let n = tx
            .execute("DELETE FROM history WHERE nzo_id = ?1", params![nzo_id])
            .map_err(db_err)?;
        if n > 0 {
            tx.execute(
                "DELETE FROM job_payloads
                     WHERE nzo_id = ?1
                       AND NOT EXISTS (
                           SELECT 1 FROM jobs
                           WHERE jobs.nzo_id = ?1
                             AND jobs.status NOT IN ('Completed', 'Failed', 'Deleted')
                       )",
                params![nzo_id],
            )
            .map_err(db_err)?;
            tx.execute(
                "DELETE FROM job_payload_secret_refs
                     WHERE nzo_id = ?1
                       AND NOT EXISTS (
                           SELECT 1 FROM job_payloads WHERE job_payloads.nzo_id = ?1
                       )",
                params![nzo_id],
            )
            .map_err(db_err)?;
            tx.execute(
                "UPDATE jobs
                     SET password = NULL,
                         indexer_password = NULL,
                         failure_url = NULL,
                         nzb_xml = NULL
                     WHERE nzo_id = ?1
                       AND status IN ('Completed', 'Failed', 'Deleted')",
                params![nzo_id],
            )
            .map_err(db_err)?;
        }
        Ok(n)
    }

    /// Exclude archived records and stale history of jobs that are being retried.
    /// Select and mutate under one writer transaction to protect concurrent retries.
    pub fn apply_history_retention(
        &self,
        policy: crate::config::HistoryRetention,
        now: i64,
    ) -> Result<usize> {
        use crate::config::HistoryRetention;
        const ELIGIBLE: &str = "archived = 0 AND NOT EXISTS (
            SELECT 1 FROM jobs WHERE jobs.nzo_id = history.nzo_id
            AND jobs.status NOT IN ('Completed', 'Failed', 'Deleted'))";
        let (tail, arg) = match policy {
            HistoryRetention::All => return Ok(0),
            HistoryRetention::Archive => {
                return self.conn.lock().execute(
                    &format!("UPDATE history SET archived = 1 WHERE {ELIGIBLE} AND status = 'Completed'"), []
                ).map_err(db_err);
            }
            HistoryRetention::Keep(n) => (
                "ORDER BY completed DESC, nzo_id LIMIT -1 OFFSET ?1",
                i64::from(n.get()),
            ),
            HistoryRetention::Days(n) => (
                "AND completed < ?1",
                now.saturating_sub(i64::from(n.get()) * 86400),
            ),
        };
        let mut candidates = Vec::new();
        let removed = {
            let conn = self.conn.lock();
            let tx = conn.unchecked_transaction().map_err(db_err)?;
            let ids = {
                let mut stmt = tx
                    .prepare(&format!(
                        "SELECT nzo_id FROM history WHERE {ELIGIBLE} {tail}"
                    ))
                    .map_err(db_err)?;
                let rows = stmt
                    .query_map([arg], |row| row.get::<_, String>(0))
                    .map_err(db_err)?;
                rows.collect::<rusqlite::Result<Vec<_>>>().map_err(db_err)?
            };
            for id in &ids {
                self.delete_history_on_conn(&tx, id, &mut candidates)?;
            }
            tx.commit().map_err(db_err)?;
            ids.len()
        };
        self.reclaim_unreferenced_secret_refs(&candidates);
        Ok(removed)
    }

    pub fn purge_history(&self) -> Result<usize> {
        let mut reclaim_candidates = Vec::new();
        let n = {
            let conn = self.conn.lock();
            let tx = conn.unchecked_transaction().map_err(db_err)?;
            if self.secret_store.is_some() {
                secret_lifecycle::collect_purge_history_secret_refs_on_conn(
                    &tx,
                    &mut reclaim_candidates,
                )?;
            }
            tx.execute(
                "DELETE FROM job_payloads
                 WHERE (
                     nzo_id IN (SELECT nzo_id FROM history WHERE archived = 0)
                     AND NOT EXISTS (
                         SELECT 1 FROM jobs
                         WHERE jobs.nzo_id = job_payloads.nzo_id
                           AND jobs.status NOT IN ('Completed', 'Failed', 'Deleted')
                     )
                 ) OR NOT EXISTS (
                     SELECT 1 FROM jobs WHERE jobs.nzo_id = job_payloads.nzo_id
                 )",
                [],
            )
            .map_err(db_err)?;
            tx.execute(
                "DELETE FROM job_payload_secret_refs
                 WHERE NOT EXISTS (
                     SELECT 1 FROM job_payloads
                     WHERE job_payloads.nzo_id = job_payload_secret_refs.nzo_id
                 )",
                [],
            )
            .map_err(db_err)?;
            tx.execute(
                "UPDATE jobs
                 SET password = NULL,
                     indexer_password = NULL,
                     failure_url = NULL,
                     nzb_xml = NULL
                 WHERE nzo_id IN (SELECT nzo_id FROM history WHERE archived = 0)
                   AND status IN ('Completed', 'Failed', 'Deleted')",
                [],
            )
            .map_err(db_err)?;
            let n = tx
                .execute("DELETE FROM history WHERE archived = 0", [])
                .map_err(db_err)?;
            tx.commit().map_err(db_err)?;
            n
        };
        self.reclaim_unreferenced_secret_refs(&reclaim_candidates);
        Ok(n)
    }

    pub fn insert_script_log(&self, rec: &ScriptLogRecord) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO script_logs (nzo_id, script_name, stage, exit_code, output, started_at, finished_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                rec.nzo_id,
                rec.script_name,
                rec.stage,
                rec.exit_code,
                rec.output,
                rec.started_at,
                rec.finished_at,
            ],
        )
        .map_err(db_err)?;
        Ok(())
    }

    pub fn get_script_logs(&self, nzo_id: &str) -> Result<Vec<ScriptLogRecord>> {
        let conn = self.read_conn();
        query_rows(
            &conn,
            "SELECT id, nzo_id, script_name, stage, exit_code, output, started_at, finished_at
             FROM script_logs WHERE nzo_id = ?1 ORDER BY id ASC",
            params![nzo_id],
            row_to_script_log,
        )
    }

    /// Returns the last non-empty trimmed output line of the newest script log that has one.
    ///
    /// Reads only the `output` column, newest first, and stops at the first match so the cost
    /// does not grow with the number of logs per job.
    pub fn get_last_script_line(&self, nzo_id: &str) -> Result<String> {
        let conn = self.read_conn();
        let mut stmt = conn
            .prepare_cached("SELECT output FROM script_logs WHERE nzo_id = ?1 ORDER BY id DESC")
            .map_err(db_err)?;
        let mut rows = stmt.query(params![nzo_id]).map_err(db_err)?;
        while let Some(row) = rows.next().map_err(db_err)? {
            let output: String = row.get(0).map_err(db_err)?;
            if let Some(line) = output.lines().rev().map(str::trim).find(|l| !l.is_empty()) {
                return Ok(line.to_string());
            }
        }
        Ok(String::new())
    }

    pub fn record_warning(&self, kind: &str, text: &str) -> Result<()> {
        let conn = self.conn.lock();
        let now = Timestamp::now().as_second();
        conn.execute(
            "INSERT INTO app_warnings (kind, text, created_at) VALUES (?1, ?2, ?3)",
            params![kind, text, now],
        )
        .map_err(db_err)?;
        // Keep bounded history of the most recent 200 warnings.
        let _ = conn.execute(
            "DELETE FROM app_warnings WHERE id NOT IN (SELECT id FROM app_warnings ORDER BY id DESC LIMIT 200)",
            [],
        );
        Ok(())
    }

    pub fn list_warnings(&self) -> Result<Vec<WarningEntry>> {
        let conn = self.read_conn();
        query_rows(
            &conn,
            "SELECT kind, text, created_at FROM app_warnings ORDER BY id DESC LIMIT 200",
            [],
            row_to_warning,
        )
    }

    pub fn clear_warnings(&self) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute("DELETE FROM app_warnings", [])
            .map_err(db_err)?;
        Ok(())
    }

    pub fn upsert_server_stats(&self, stats: &ServerStatsRecord) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            UPSERT_SERVER_STATS_SQL,
            params![
                stats.server_name,
                stats.bytes_total as i64,
                stats.bytes_day as i64,
                stats.bytes_week as i64,
                stats.bytes_month as i64,
                stats.articles_tried as i64,
                stats.articles_success as i64,
                stats.articles_failed as i64,
                stats.last_error,
                stats.quota_baseline_bytes as i64,
            ],
        )
        .map_err(db_err)?;
        Ok(())
    }

    pub fn list_server_stats(&self) -> Result<Vec<ServerStatsRecord>> {
        let conn = self.read_conn();
        query_rows(
            &conn,
            "SELECT server_name, bytes_total, bytes_day, bytes_week, bytes_month,
                    articles_tried, articles_success, articles_failed, last_error,
                    quota_baseline_bytes
             FROM server_stats",
            [],
            row_to_server_stats,
        )
    }

    pub fn upsert_rss_item(&self, item: &RssItemRecord) -> Result<()> {
        let mut reclaim_candidates = Vec::new();
        {
            let conn = self.conn.lock();
            if self.secret_store.is_some() {
                let old_ref: Option<Option<String>> = conn
                    .query_row(
                        "SELECT url_secret_ref FROM rss_items WHERE feed_name = ?1 AND guid = ?2",
                        params![item.feed_name, item.guid],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(db_err)?;
                if let Some(old) = old_ref.flatten().filter(|s| is_secret_ref(s)) {
                    if item.url_secret_ref.as_deref() != Some(old.as_str()) {
                        reclaim_candidates.push(old);
                    }
                }
            }
            conn.execute(
                r#"
                INSERT OR REPLACE INTO rss_items (
                    feed_name, guid, title, url, pub_date, size_bytes, category, status, nzo_id, url_secret_ref
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                "#,
                params![
                    item.feed_name,
                    item.guid,
                    item.title,
                    item.url,
                    item.pub_date,
                    item.size_bytes as i64,
                    item.category,
                    item.status,
                    item.nzo_id,
                    item.url_secret_ref,
                ],
            )
            .map_err(db_err)?;
        }
        self.reclaim_unreferenced_secret_refs(&reclaim_candidates);
        Ok(())
    }

    pub fn list_rss_items(&self, feed_name: &str) -> Result<Vec<RssItemRecord>> {
        let conn = self.read_conn();
        query_rows(
            &conn,
            "SELECT feed_name, guid, title, url, pub_date, size_bytes, category, status, nzo_id, url_secret_ref
             FROM rss_items WHERE feed_name = ?1 ORDER BY pub_date DESC",
            params![feed_name],
            row_to_rss_item,
        )
    }

    pub fn clear_rss_items(&self, feed_name: &str) -> Result<()> {
        let mut reclaim_candidates = Vec::new();
        {
            let conn = self.conn.lock();
            if self.secret_store.is_some() {
                secret_lifecycle::collect_rss_feed_secret_refs_on_conn(
                    &conn,
                    feed_name,
                    &mut reclaim_candidates,
                )?;
            }
            conn.execute(
                "DELETE FROM rss_items WHERE feed_name = ?1",
                params![feed_name],
            )
            .map_err(db_err)?;
            conn.execute(
                "DELETE FROM rss_feed_state WHERE feed_name = ?1",
                params![feed_name],
            )
            .map_err(db_err)?;
        }
        self.reclaim_unreferenced_secret_refs(&reclaim_candidates);
        Ok(())
    }

    pub fn is_rss_feed_initialized(&self, feed_name: &str) -> Result<bool> {
        let conn = self.read_conn();
        let found: Option<i64> = conn
            .query_row(
                "SELECT initialized_at FROM rss_feed_state WHERE feed_name = ?1",
                params![feed_name],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?;
        Ok(found.is_some())
    }

    pub fn mark_rss_feed_initialized(&self, feed_name: &str, now: i64) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO rss_feed_state (feed_name, initialized_at, last_poll_at)
             VALUES (?1, ?2, ?2)
             ON CONFLICT(feed_name) DO UPDATE SET last_poll_at = excluded.last_poll_at",
            params![feed_name, now],
        )
        .map_err(db_err)?;
        Ok(())
    }

    /// Check whether `dir` (after canonical/lexical normalization) is still owned by an active
    /// or retryable `Failed` job in `jobs`, optionally excluding `excluding_nzo_id`.
    pub fn is_work_dir_owned(&self, dir: &Path, excluding_nzo_id: Option<&str>) -> Result<bool> {
        let target = sql::normalize_work_dir_path(dir);
        let owners = self.list_work_dir_owner_jobs()?;
        for job in owners {
            if excluding_nzo_id.is_some_and(|ex| ex == job.nzo_id) {
                continue;
            }
            if sql::job_owned_work_dirs(&job)
                .into_iter()
                .any(|owned| owned == target)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Detect orphaned job directories in `download_dir` not owned by any active or retryable `Failed` job.
    pub fn find_orphan_dirs(&self, download_dir: &Path) -> Result<Vec<PathBuf>> {
        if !download_dir.exists() {
            return Ok(Vec::new());
        }
        let owners: Vec<JobRecord> = self.list_work_dir_owner_jobs()?;
        let mut owned_dirs: std::collections::HashSet<PathBuf> =
            std::collections::HashSet::with_capacity(owners.len() * 2);
        for j in &owners {
            for d in sql::job_owned_work_dirs(j) {
                owned_dirs.insert(d);
            }
            owned_dirs.insert(j.work_dir.clone());
        }

        let mut orphans = Vec::new();
        for entry in std::fs::read_dir(download_dir)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let fname = entry.file_name().to_string_lossy().into_owned();
            if fname.starts_with('.') || fname.starts_with("_UNPACK_") {
                continue;
            }
            if owned_dirs.contains(&path) {
                continue;
            }
            let normalized = sql::normalize_work_dir_path(&path);
            if owned_dirs.contains(&normalized) {
                continue;
            }
            // Retry rekeys the job but keeps its original scratch directory.
            // Check the published path directly, retaining the ID lookup for
            // aliases (e.g. the download root changed from a symlink).
            let published_dirs = query_rows(
                &self.read_conn(),
                "SELECT work_dir FROM jobs WHERE published=1 AND status='Completed'
                 AND work_dir IN (?1, ?2)
                 UNION ALL
                 SELECT work_dir FROM jobs WHERE nzo_id=?3 AND published=1 AND status='Completed'",
                params![path.to_string_lossy(), normalized.to_string_lossy(), fname],
                |row| row.get::<_, String>(0),
            )?;
            if published_dirs.iter().any(|dir| {
                Path::new(dir) == path || sql::normalize_work_dir_path(Path::new(dir)) == normalized
            }) {
                continue;
            }
            orphans.push(path);
        }
        orphans.sort();
        Ok(orphans)
    }

    /// Remove redundant zero-progress `orphan_recovery` rows that point to the exact same
    /// normalized working directory as an existing retryable `Failed` job.
    /// Deletes ONLY the redundant DB row; never modifies disk files or the original job/history.
    fn prune_redundant_orphan_recovery_jobs(&self) -> Result<Vec<String>> {
        let owners = self.list_work_dir_owner_jobs()?;
        let mut by_dir: HashMap<PathBuf, Vec<JobRecord>> = HashMap::new();
        for job in owners {
            by_dir
                .entry(sql::normalize_work_dir_path(&job.work_dir))
                .or_default()
                .push(job);
        }

        let mut pruned = Vec::new();
        for group in by_dir.into_values() {
            if group.len() < 2 {
                continue;
            }
            let has_original_failed_owner = group
                .iter()
                .any(|j| j.status == JobStatus::Failed && j.source.kind != "orphan_recovery");
            if !has_original_failed_owner {
                continue;
            }
            for dup in &group {
                if dup.source.kind != "orphan_recovery"
                    || dup.status != JobStatus::Paused
                    || dup.bytes_downloaded != 0
                    || dup.retry_count != 0
                {
                    continue;
                }
                let verified_segs: i64 = {
                    let conn = self.read_conn();
                    conn.query_row(
                        "SELECT COUNT(*) FROM job_segments WHERE nzo_id = ?1 AND state = 'verified'",
                        params![dup.nzo_id],
                        |r| r.get(0),
                    )
                    .map_err(db_err)?
                };
                if verified_segs == 0 && self.delete_job(&dup.nzo_id)? {
                    pruned.push(dup.nzo_id.clone());
                }
            }
        }
        pruned.sort();
        Ok(pruned)
    }

    /// Resolve a safe display name and original `.nzb` filename for an orphan directory.
    ///
    /// Resolution order:
    /// 1. If the directory basename matches a prior `jobs` or `history` record (`nzo_id`) AND
    ///    the parsed NZB `content_hash` matches that record, restore that record's display name
    ///    (preserving user renames) and original `.nzb` filename. Never matches unrelated rows
    ///    solely by `content_hash`.
    /// 2. Otherwise (true orphan or ID/hash mismatch), fall back safely to:
    ///    a) trusted `<meta type="title">` when unambiguous (`!title_conflict`),
    ///    b) non-internal `.nzb` filename stem inside the orphan directory,
    ///    c) unanimous bracketed release name across multiple `<file subject="...">` entries,
    ///    d) safe sanitized folder basename, or `"orphan_job"`.
    pub fn resolve_orphan_metadata(
        &self,
        orphan_dir: &Path,
        nzb_path: &Path,
        parsed: &NzbDocument,
    ) -> Result<ResolvedOrphanMetadata> {
        let folder_name = orphan_dir
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let nzb_basename = nzb_path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();

        // Tier 1: Exact ID lookup in `jobs` / `history` cross-checked against NZB `content_hash`.
        if !folder_name.is_empty() && !parsed.content_hash.is_empty() {
            if let Some(old_job) = self.get_job(&folder_name)? {
                if !old_job.content_hash.is_empty() && old_job.content_hash == parsed.content_hash {
                    if let Some(restored_name) = crate::nzb::sanitize_safe_job_name(&old_job.name)
                        .filter(|n| !crate::nzb::is_internal_job_id(n))
                    {
                        let mut orig_nzb = old_job
                            .source
                            .original_filename
                            .as_deref()
                            .and_then(crate::nzb::sanitize_safe_job_name)
                            .filter(|f| !crate::nzb::is_internal_saved_nzb_filename(f));
                        if orig_nzb.is_none() {
                            if let Some(old_hist) = self.get_history_item(&folder_name)? {
                                if old_hist.content_hash == parsed.content_hash {
                                    orig_nzb =
                                        crate::nzb::sanitize_safe_job_name(&old_hist.nzb_name)
                                            .filter(|f| {
                                                !crate::nzb::is_internal_saved_nzb_filename(f)
                                            });
                                }
                            }
                        }
                        let original_filename =
                            orig_nzb.or_else(|| Some(format!("{restored_name}.nzb")));
                        return Ok(ResolvedOrphanMetadata {
                            name: restored_name,
                            original_filename,
                            matched_previous_nzo_id: Some(old_job.nzo_id),
                        });
                    }
                }
            } else if let Some(old_hist) = self.get_history_item(&folder_name)? {
                if !old_hist.content_hash.is_empty() && old_hist.content_hash == parsed.content_hash
                {
                    if let Some(restored_name) = crate::nzb::sanitize_safe_job_name(&old_hist.name)
                        .filter(|n| !crate::nzb::is_internal_job_id(n))
                    {
                        let orig_nzb = crate::nzb::sanitize_safe_job_name(&old_hist.nzb_name)
                            .filter(|f| !crate::nzb::is_internal_saved_nzb_filename(f));
                        let original_filename =
                            orig_nzb.or_else(|| Some(format!("{restored_name}.nzb")));
                        return Ok(ResolvedOrphanMetadata {
                            name: restored_name,
                            original_filename,
                            matched_previous_nzo_id: Some(old_hist.nzo_id),
                        });
                    }
                }
            }
        }

        // Tier 2: Safe orphan fallbacks (never matching unrelated records solely by content_hash).
        let explicit_nzb_file = crate::nzb::sanitize_safe_job_name(&nzb_basename)
            .filter(|f| !crate::nzb::is_internal_saved_nzb_filename(f));
        let explicit_nzb_stem = explicit_nzb_file.as_deref().and_then(|f| {
            let stem = f
                .strip_suffix(".nzb")
                .or_else(|| f.strip_suffix(".NZB"))
                .unwrap_or(f);
            crate::nzb::is_trusted_orphan_title(stem)
        });
        let trusted_meta_title = if !parsed.meta.title_conflict {
            parsed
                .meta
                .title
                .as_deref()
                .and_then(crate::nzb::is_trusted_orphan_title)
        } else {
            None
        };
        let consistent_subject_name =
            crate::nzb::extract_consistent_subject_release_name(&parsed.files);
        let safe_folder_name = crate::nzb::sanitize_safe_job_name(&folder_name);

        let (name, derived_meaningful_name) = if let Some(title) = trusted_meta_title {
            (title, true)
        } else if let Some(stem) = explicit_nzb_stem {
            (stem, true)
        } else if let Some(subj_release) = consistent_subject_name {
            (subj_release, true)
        } else if let Some(folder) = safe_folder_name {
            let meaningful = !crate::nzb::is_internal_job_id(&folder);
            (folder, meaningful)
        } else {
            ("orphan_job".to_string(), false)
        };

        let original_filename = if let Some(real_nzb) = explicit_nzb_file {
            Some(real_nzb)
        } else if derived_meaningful_name {
            Some(format!("{name}.nzb"))
        } else if !nzb_basename.is_empty() {
            Some(nzb_basename)
        } else {
            Some("__nzbrush_job.nzb".to_string())
        };

        Ok(ResolvedOrphanMetadata {
            name,
            original_filename,
            matched_previous_nzo_id: None,
        })
    }

    /// Perform Queue Repair: reset interrupted jobs to Queued/Paused, reconcile disk, recover orphans.
    pub fn queue_repair(&self, download_dir: &Path) -> Result<QueueRepairReport> {
        self.queue_repair_with(download_dir, &std::collections::HashSet::new(), false)
    }

    /// [`Self::queue_repair`] for a running engine: jobs in `busy` are owned by a live worker
    /// and left alone. An interrupted unpublished job past its transfer goes back to waiting
    /// post-processing. A published job whose script started without an exit record keeps
    /// its files; with `script_can_fail` its result is Failed, otherwise Completed.
    pub fn queue_repair_with(
        &self,
        download_dir: &Path,
        busy: &std::collections::HashSet<String>,
        script_can_fail: bool,
    ) -> Result<QueueRepairReport> {
        let _ = self.reconcile_par2_recovery_flags(None)?;
        let mut report = QueueRepairReport {
            pruned_duplicate_orphans: self.prune_redundant_orphan_recovery_jobs()?,
            ..Default::default()
        };
        let active = self.list_active_jobs()?;

        for mut job in active {
            if busy.contains(&job.nzo_id) {
                continue;
            }
            if job.published {
                // Already published before crash/shutdown: finalize as Completed without re-publishing!
                job.status = if job.status == JobStatus::RunningScript {
                    // The script may or may not have run to its end; nothing records it.
                    job.stage_log.push(StageLogEntry {
                        name: "Script".into(),
                        actions: vec![
                            "Script result unknown: interrupted before it exited; published files kept"
                                .into(),
                        ],
                    });
                    report.script_result_unknown_ids.push(job.nzo_id.clone());
                    if script_can_fail {
                        job.fail_message = "Files published; script result unknown".into();
                        JobStatus::Failed
                    } else {
                        JobStatus::Completed
                    }
                } else {
                    JobStatus::Completed
                };
                job.completed_at = Some(Timestamp::now().as_second());
                self.update_job(&job)?;
                report.finalized_published_jobs += 1;
                report.finalized_published_ids.push(job.nzo_id.clone());
                continue;
            }
            if job.status.is_postproc() && !job.paused {
                // Only resume directly into post-processing when `work_dir` still exists and
                // holds either an intact post-processing checkpoint, an explicitly fileless job,
                // or at least one non-internal file/directory on disk; if scratch files vanished
                // while `job_files` expects files, reset back to `Queued` so they re-download.
                let has_checkpoint_intact = match self.get_postproc_checkpoint(&job.nzo_id)? {
                    Some(cp) => {
                        let intact = job.work_dir.is_dir()
                            && matches!(cp.stage.as_str(), "unpack" | "cleanup" | "unwanted_ext")
                            && !cp.files.is_empty()
                            && cp.files.iter().all(|entry| {
                                crate::archive::safe_join_extract_path(
                                    &job.work_dir,
                                    &entry.relative_path,
                                    false,
                                )
                                .ok()
                                .and_then(|p| crate::par2::compute_file_prefix_16k_md5(&p).ok())
                                .is_some_and(|(len, md5)| {
                                    len == entry.file_len && md5 == entry.prefix_16k_md5
                                })
                            });
                        if !intact {
                            let _ = self.clear_postproc_checkpoint(&job.nzo_id);
                        }
                        intact
                    }
                    None => false,
                };
                let has_active_job_files =
                    self.get_job_files(&job.nzo_id)?.iter().any(|f| !f.deleted);
                let has_work_dir_payload = job.work_dir.is_dir()
                    && std::fs::read_dir(&job.work_dir).ok().is_some_and(|rd| {
                        rd.flatten().any(|e| {
                            let name = e.file_name();
                            let s = name.to_string_lossy();
                            !s.starts_with("__nzbrush_") && !s.starts_with("._nzbrush_")
                        })
                    });
                if !has_active_job_files
                    || (job.work_dir.is_dir() && (has_checkpoint_intact || has_work_dir_payload))
                {
                    if job.status != JobStatus::Verifying {
                        job.status = JobStatus::Verifying;
                        self.update_job(&job)?;
                    }
                    report.resumed_postproc_ids.push(job.nzo_id.clone());
                    continue;
                }
            }
            if matches!(
                job.status,
                JobStatus::Downloading
                    | JobStatus::Verifying
                    | JobStatus::Repairing
                    | JobStatus::Unpacking
                    | JobStatus::RunningScript
                    | JobStatus::Moving
            ) {
                job.status = if job.paused {
                    JobStatus::Paused
                } else {
                    JobStatus::Queued
                };
                self.update_job(&job)?;
                report.reset_jobs += 1;
            }
        }

        // Check orphan dirs containing a saved `__nzbrush_job.nzb` for recovery
        let orphans = self.find_orphan_dirs(download_dir)?;
        for orphan in orphans {
            if self.is_work_dir_owned(&orphan, None)? {
                continue;
            }
            let nzb_path = orphan.join("__nzbrush_job.nzb");
            if nzb_path.exists() {
                if let Ok(bytes) = std::fs::read(&nzb_path) {
                    if let Ok(parsed) = crate::nzb::parse_nzb(&bytes, true) {
                        if self.is_work_dir_owned(&orphan, None)? {
                            continue;
                        }
                        let resolved =
                            self.resolve_orphan_metadata(&orphan, &nzb_path, &parsed.document)?;
                        let order = self.next_queue_order()?;
                        let rec = build_orphan_job_record(&orphan, resolved, &parsed, order);
                        self.insert_job(&rec, &parsed.document)?;
                        report.recovered_orphans.push(rec.nzo_id);
                    }
                }
            } else {
                report.unrecoverable_orphans.push(orphan);
            }
        }

        Ok(report)
    }

    /// Create a consistent, credential-redacted SQLite backup file atomically with owner-only
    /// (`0600`) permissions. Never mutates the live online database; scrubs the temporary backup
    /// copy and runs `PRAGMA secure_delete = ON; VACUUM;` before atomic rename.
    pub fn backup_to(&self, dest_path: &Path) -> Result<()> {
        self.backup_to_with_secrets(dest_path, &[])
    }

    /// Like [`Self::backup_to`], also scrubbing any raw or percent-encoded occurrences of
    /// `extra_secrets` (e.g. configured indexer keys and RSS feed secrets) from the backup copy.
    pub fn backup_to_with_secrets(&self, dest_path: &Path, extra_secrets: &[String]) -> Result<()> {
        let (resolved_dest, tmp_path) = resolve_safe_backup_dest(&self.db_path, dest_path)?;

        let backup_res = (|| -> Result<()> {
            let mut dst = Connection::open(&tmp_path).map_err(db_err)?;
            {
                let conn = self.conn.lock();
                run_sqlite_backup(&conn, &mut dst)?;
            }
            super::backup_scrub::scrub_backup_database(&mut dst, extra_secrets)?;
            drop(dst);
            Ok(())
        })();
        if let Err(e) = backup_res {
            let _ = std::fs::remove_file(&tmp_path);
            let _ = std::fs::remove_file(tmp_path.with_extension("db-wal"));
            let _ = std::fs::remove_file(tmp_path.with_extension("db-shm"));
            return Err(e);
        }
        if let Err(e) = std::fs::rename(&tmp_path, &resolved_dest) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e.into());
        }
        Ok(())
    }

    /// Read a retained SQLite backup for download, transparently re-scrubbing pre-upgrade
    /// snapshots that lack the current `backup_scrub_version` marker in an isolated staging copy.
    pub fn read_scrubbed_backup_bytes(
        &self,
        backup_path: &Path,
        extra_secrets: &[String],
        max_bytes: u64,
    ) -> Result<Vec<u8>> {
        super::backup_scrub::read_scrubbed_backup_bytes(
            &self.db_path,
            backup_path,
            extra_secrets,
            max_bytes,
        )
    }

    /// Validate and migrate `backup_path` in an isolated staging database, merge live rolling
    /// indexer quota history and `auto_backup_last_run` into the staged snapshot, and verify
    /// staging integrity before atomically replacing the live database.
    pub fn restore_from(&self, backup_path: &Path) -> Result<()> {
        let mut staged =
            super::backup_scrub::prepare_staged_restore(&self.db_path, backup_path, |staging| {
                Self::init_schema_on_conn(staging, self.secret_store.as_deref())?;
                Self::reconcile_par2_recovery_flags_on_conn(staging, None)?;
                Ok(())
            })?;
        let mut conn = self.conn.lock();
        let read_guards = self.read_pool.as_ref().map(|p| p.lock_all());
        let preserved = super::backup_scrub::capture_live_state_for_restore(&conn)?;
        super::backup_scrub::reapply_live_state_after_restore(&mut staged.conn, preserved)?;
        super::backup_scrub::verify_sqlite_quick_check(&staged.conn, "Staged backup")?;
        run_sqlite_backup(&staged.conn, &mut conn)?;
        conn.flush_prepared_statement_cache();
        if let Some(ref guards) = read_guards {
            for g in guards {
                g.flush_prepared_statement_cache();
            }
        }
        conn.execute_batch("DROP TRIGGER IF EXISTS temp.reclaim_published_segments")
            .map_err(db_err)?;
        super::segment_cleanup::install(&conn)?;
        Ok(())
    }

    /// Persist clean-shutdown file checkpoints and streaming PAR2 snapshot for a job atomically.
    pub fn save_clean_restart_state(
        &self,
        nzo_id: &str,
        files: &[CleanRestartFileRecord],
        par2_snapshot_json: Option<&str>,
    ) -> Result<()> {
        self.save_clean_restart_state_with_crc_flags(
            nzo_id,
            files,
            &HashMap::new(),
            par2_snapshot_json,
        )
    }

    /// Persist clean-shutdown file checkpoints, per-file CRC flags, and streaming PAR2 snapshot
    /// for a job atomically.
    pub fn save_clean_restart_state_with_crc_flags(
        &self,
        nzo_id: &str,
        files: &[CleanRestartFileRecord],
        crc_flags: &HashMap<usize, (bool, bool)>,
        par2_snapshot_json: Option<&str>,
    ) -> Result<()> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(db_err)?;
        delete_clean_restart_rows(&tx, nzo_id)?;

        if !files.is_empty() {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO clean_restart_files (
                        nzo_id, file_index, filename, completed, file_len,
                        mtime_sec, mtime_nsec, ctime_sec, ctime_nsec, dev, ino,
                        verified_segment_count, total_size, declared_crc32, ranges_json,
                        has_unverified_part_crc, declared_file_crc_conflicted
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
                )
                .map_err(db_err)?;
            for rec in files {
                let ranges_json = serde_json::to_string(&rec.ranges)
                    .map_err(|e| NzbError::Database(e.to_string()))?;
                let (unverified, conflicted) = crc_flags
                    .get(&rec.file_index)
                    .copied()
                    .unwrap_or((false, false));
                stmt.execute(params![
                    nzo_id,
                    rec.file_index as i64,
                    rec.filename,
                    i32::from(rec.completed),
                    rec.file_len as i64,
                    rec.mtime_sec,
                    rec.mtime_nsec.map(|v| v as i64),
                    rec.ctime_sec,
                    rec.ctime_nsec.map(|v| v as i64),
                    rec.dev,
                    rec.ino,
                    rec.verified_segment_count as i64,
                    rec.total_size.map(|v| v as i64),
                    rec.declared_crc32.map(|v| v as i64),
                    ranges_json,
                    i32::from(unverified),
                    i32::from(conflicted),
                ])
                .map_err(db_err)?;
            }
        }

        if let Some(snap_json) = par2_snapshot_json {
            tx.execute(
                "INSERT INTO clean_restart_par2 (nzo_id, snapshot_json) VALUES (?1, ?2)",
                params![nzo_id, snap_json],
            )
            .map_err(db_err)?;
        }

        tx.commit().map_err(db_err)?;
        Ok(())
    }

    /// Read persisted `(has_unverified_part_crc, declared_file_crc_conflicted)` flags from
    /// `clean_restart_files` for `nzo_id` without consuming the checkpoint rows.
    pub fn get_clean_restart_file_crc_flags(
        &self,
        nzo_id: &str,
    ) -> Result<HashMap<usize, (bool, bool)>> {
        query_file_crc_flags(&self.read_conn(), "clean_restart_files", nzo_id)
    }

    /// Atomically load and consume (delete) any persisted clean-shutdown state for `nzo_id`.
    /// When no checkpoint exists, performs read-only queries with zero SQLite writes.
    pub fn take_clean_restart_state(
        &self,
        nzo_id: &str,
    ) -> Result<(HashMap<usize, CleanRestartFileRecord>, Option<String>)> {
        let (files, _crc_flags, snapshot_json) =
            self.take_clean_restart_state_with_crc_flags(nzo_id)?;
        Ok((files, snapshot_json))
    }

    /// Atomically load and consume (delete) any persisted clean-shutdown state and per-file CRC
    /// flags for `nzo_id`. When no checkpoint exists, performs read-only queries with zero writes.
    #[allow(clippy::type_complexity)]
    pub fn take_clean_restart_state_with_crc_flags(
        &self,
        nzo_id: &str,
    ) -> Result<(
        HashMap<usize, CleanRestartFileRecord>,
        HashMap<usize, (bool, bool)>,
        Option<String>,
    )> {
        let mut conn = self.conn.lock();
        let file_rows = query_rows(
            &conn,
            "SELECT file_index, filename, completed, file_len,
                    mtime_sec, mtime_nsec, ctime_sec, ctime_nsec, dev, ino,
                    verified_segment_count, total_size, declared_crc32, ranges_json,
                    has_unverified_part_crc, declared_file_crc_conflicted
             FROM clean_restart_files WHERE nzo_id = ?1",
            params![nzo_id],
            |r| {
                let rec = row_to_clean_restart_file(r)?;
                let unverified = r.get::<_, i32>(14)? != 0;
                let conflicted = r.get::<_, i32>(15)? != 0;
                Ok((rec, (unverified, conflicted)))
            },
        )?;
        let mut files = HashMap::with_capacity(file_rows.len());
        let mut crc_flags = HashMap::new();
        for (rec, flags) in file_rows {
            if flags.0 || flags.1 {
                crc_flags.insert(rec.file_index, flags);
            }
            files.insert(rec.file_index, rec);
        }

        let snapshot_json: Option<String> = conn
            .query_row(
                "SELECT snapshot_json FROM clean_restart_par2 WHERE nzo_id = ?1",
                params![nzo_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?;

        if files.is_empty() && snapshot_json.is_none() {
            return Ok((files, crc_flags, None));
        }

        let tx = conn.transaction().map_err(db_err)?;
        delete_clean_restart_rows(&tx, nzo_id)?;
        tx.commit().map_err(db_err)?;

        Ok((files, crc_flags, snapshot_json))
    }

    /// Delete any persisted clean-shutdown state for `nzo_id`. Performs zero SQLite writes when
    /// no checkpoint exists.
    pub fn clear_clean_restart_state(&self, nzo_id: &str) -> Result<()> {
        let mut conn = self.conn.lock();
        let has_any: i64 = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM clean_restart_files WHERE nzo_id = ?1)
                 OR EXISTS(SELECT 1 FROM clean_restart_par2 WHERE nzo_id = ?1)",
                params![nzo_id],
                |r| r.get(0),
            )
            .map_err(db_err)?;
        if has_any == 0 {
            return Ok(());
        }
        let tx = conn.transaction().map_err(db_err)?;
        delete_clean_restart_rows(&tx, nzo_id)?;
        tx.commit().map_err(db_err)?;
        Ok(())
    }

    /// Persist a durable post-processing resume checkpoint for `nzo_id`.
    pub fn save_postproc_checkpoint(
        &self,
        nzo_id: &str,
        checkpoint: &PostProcCheckpoint,
    ) -> Result<()> {
        let json =
            serde_json::to_string(checkpoint).map_err(|e| NzbError::Database(e.to_string()))?;
        let now = Timestamp::now().as_second();
        let conn = self.conn.lock();
        conn.execute(
            "INSERT OR REPLACE INTO postproc_checkpoints (nzo_id, checkpoint_json, updated_at)
             VALUES (?1, ?2, ?3)",
            params![nzo_id, json, now],
        )
        .map_err(db_err)?;
        Ok(())
    }

    /// Load a persisted post-processing resume checkpoint for `nzo_id`, if any.
    pub fn get_postproc_checkpoint(&self, nzo_id: &str) -> Result<Option<PostProcCheckpoint>> {
        let conn = self.read_conn();
        let raw: Option<String> = conn
            .query_row(
                "SELECT checkpoint_json FROM postproc_checkpoints WHERE nzo_id = ?1",
                params![nzo_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?;
        match raw {
            Some(s) => match serde_json::from_str(&s) {
                Ok(cp) => Ok(Some(cp)),
                Err(_) => Ok(None),
            },
            None => Ok(None),
        }
    }

    /// Delete any persisted post-processing resume checkpoint for `nzo_id`.
    pub fn clear_postproc_checkpoint(&self, nzo_id: &str) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "DELETE FROM postproc_checkpoints WHERE nzo_id = ?1",
            params![nzo_id],
        )
        .map_err(db_err)?;
        Ok(())
    }

    /// Load all persisted watch-folder file states (`ingested`, `rejected`, `partial`).
    pub fn list_watch_file_states(&self) -> Result<Vec<WatchFileStateRecord>> {
        let conn = self.read_conn();
        query_rows(
            &conn,
            "SELECT path, file_len, mtime_sec, mtime_nsec, status, completed_indices_json, had_enqueued
             FROM watch_file_state
             ORDER BY path ASC",
            [],
            row_to_watch_file_state,
        )
    }

    /// Persist or update watch-folder file state for `rec.path`.
    pub fn upsert_watch_file_state(&self, rec: &WatchFileStateRecord) -> Result<()> {
        let conn = self.conn.lock();
        let completed_json =
            serde_json::to_string(&rec.completed_indices).unwrap_or_else(|_| "[]".into());
        let now = Timestamp::now().as_second();
        conn.execute(
            r#"
            INSERT OR REPLACE INTO watch_file_state (
                path, file_len, mtime_sec, mtime_nsec, status,
                completed_indices_json, had_enqueued, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
            "#,
            params![
                rec.path,
                rec.file_len as i64,
                rec.mtime_sec,
                rec.mtime_nsec.map(i64::from),
                rec.status,
                completed_json,
                rec.had_enqueued as i32,
                now,
            ],
        )
        .map_err(db_err)?;
        Ok(())
    }

    /// Delete any persisted watch-folder file state for `path`.
    pub fn delete_watch_file_state(&self, path: &str) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "DELETE FROM watch_file_state WHERE path = ?1",
            params![path],
        )
        .map_err(db_err)?;
        Ok(())
    }

    /// Check for duplicate jobs by title or content_hash in active queue or history.
    pub fn find_duplicate_by_title_or_hash(
        &self,
        title: &str,
        content_hash: &str,
    ) -> Result<Option<String>> {
        let conn = self.read_conn();
        if let Some(id) = conn
            .query_row(
                "SELECT nzo_id FROM jobs WHERE status != 'Fetching' AND (LOWER(name) = LOWER(?1) OR (content_hash != '' AND content_hash = ?2)) LIMIT 1",
                params![title, content_hash],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(db_err)?
        {
            return Ok(Some(id));
        }
        if let Some(id) = conn
            .query_row(
                "SELECT nzo_id FROM history WHERE status = 'Completed' AND (LOWER(name) = LOWER(?1) OR (content_hash != '' AND content_hash = ?2)) LIMIT 1",
                params![title, content_hash],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(db_err)?
        {
            return Ok(Some(id));
        }
        Ok(None)
    }
}

/// Retain 31 days of API call timestamps so widening an indexer's rolling window
/// (up to 720h / 30 days) still reflects recent historical calls accurately.
const INDEXER_QUOTA_MAX_RETENTION_SECS: i64 = 31 * 86_400;

/// Read-only snapshot of an indexer's rolling-window API call usage and remaining budget.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexerApiQuotaStatus {
    pub used: u32,
    pub limit: Option<u32>,
    pub window_hours: u32,
    pub remaining: Option<u32>,
    pub exceeded: bool,
    pub retry_after_secs: Option<u64>,
}

/// Result of attempting to atomically reserve a single outbound indexer API call slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IndexerApiQuotaReservation {
    Allowed {
        row_id: i64,
        used: u32,
        limit: Option<u32>,
        window_hours: u32,
    },
    Exceeded {
        used: u32,
        limit: u32,
        window_hours: u32,
        retry_after_secs: u64,
    },
}

fn effective_quota_window_secs(window_hours: u32) -> (u32, i64) {
    let effective_hours = window_hours.clamp(1, crate::config::MAX_INDEXER_API_LIMIT_WINDOW_HOURS);
    (effective_hours, i64::from(effective_hours) * 3600)
}

fn compute_quota_retry_after_secs(
    oldest_called_at: Option<i64>,
    window_secs: i64,
    now_secs: i64,
) -> u64 {
    oldest_called_at
        .map(|t| {
            t.saturating_add(window_secs)
                .saturating_sub(now_secs)
                .max(1) as u64
        })
        .unwrap_or(window_secs as u64)
}

fn query_indexer_quota_window(
    conn: &rusqlite::Connection,
    indexer_id: &str,
    limit: Option<u32>,
    window_secs: i64,
    now_secs: i64,
) -> Result<(u32, Option<u64>)> {
    let window_cutoff = now_secs.saturating_sub(window_secs);
    let used_i64: i64 = conn
        .query_row(
            "SELECT COUNT(*)
             FROM indexer_api_calls
             WHERE indexer_id = ?1 AND called_at > ?2",
            params![indexer_id, window_cutoff],
            |r| r.get(0),
        )
        .map_err(db_err)?;
    let used = u32::try_from(used_i64.max(0)).unwrap_or(u32::MAX);

    let retry_after_secs = if let Some(max) = limit.filter(|&max| used >= max) {
        let offset = i64::from(used.saturating_sub(max));
        let nth_oldest: Option<i64> = conn
            .query_row(
                "SELECT called_at
                 FROM indexer_api_calls
                 WHERE indexer_id = ?1 AND called_at > ?2
                 ORDER BY called_at ASC
                 LIMIT 1 OFFSET ?3",
                params![indexer_id, window_cutoff, offset],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?;
        Some(compute_quota_retry_after_secs(
            nth_oldest,
            window_secs,
            now_secs,
        ))
    } else {
        None
    };

    Ok((used, retry_after_secs))
}

impl StateStore {
    /// Atomically prune expired retention rows, check the indexer's rolling-window call count,
    /// and insert a new call record if within `limit`.
    pub fn try_reserve_indexer_api_call(
        &self,
        indexer_id: &str,
        limit: Option<u32>,
        window_hours: u32,
        kind: &str,
        now_secs: i64,
    ) -> Result<IndexerApiQuotaReservation> {
        let (effective_hours, window_secs) = effective_quota_window_secs(window_hours);
        let retention_cutoff = now_secs.saturating_sub(INDEXER_QUOTA_MAX_RETENTION_SECS);

        let mut conn = self.conn.lock();
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(db_err)?;

        tx.execute(
            "DELETE FROM indexer_api_calls WHERE called_at <= ?1",
            params![retention_cutoff],
        )
        .map_err(db_err)?;

        let (used, retry_after_secs) =
            query_indexer_quota_window(&tx, indexer_id, limit, window_secs, now_secs)?;

        if let (Some(max), Some(retry_after_secs)) = (limit, retry_after_secs) {
            tx.commit().map_err(db_err)?;
            return Ok(IndexerApiQuotaReservation::Exceeded {
                used,
                limit: max,
                window_hours: effective_hours,
                retry_after_secs,
            });
        }

        tx.execute(
            "INSERT INTO indexer_api_calls (indexer_id, called_at, kind) VALUES (?1, ?2, ?3)",
            params![indexer_id, now_secs, kind],
        )
        .map_err(db_err)?;
        let row_id = tx.last_insert_rowid();
        tx.commit().map_err(db_err)?;

        Ok(IndexerApiQuotaReservation::Allowed {
            row_id,
            used: used.saturating_add(1),
            limit,
            window_hours: effective_hours,
        })
    }

    /// Release a previously reserved API call row (e.g. when aborted before sending on the wire).
    pub fn release_indexer_api_call(&self, row_id: i64) -> Result<bool> {
        let conn = self.conn.lock();
        let deleted = conn
            .execute(
                "DELETE FROM indexer_api_calls WHERE id = ?1",
                params![row_id],
            )
            .map_err(db_err)?;
        Ok(deleted > 0)
    }

    /// Read-only snapshot of an indexer's rolling-window API quota status at `now_secs`.
    pub fn indexer_api_quota_status(
        &self,
        indexer_id: &str,
        limit: Option<u32>,
        window_hours: u32,
        now_secs: i64,
    ) -> Result<IndexerApiQuotaStatus> {
        let (effective_hours, window_secs) = effective_quota_window_secs(window_hours);
        let conn = self.read_conn();
        let (used, retry_after_secs) =
            query_indexer_quota_window(&conn, indexer_id, limit, window_secs, now_secs)?;
        let remaining = limit.map(|l| l.saturating_sub(used));
        let exceeded = retry_after_secs.is_some();

        Ok(IndexerApiQuotaStatus {
            used,
            limit,
            window_hours: effective_hours,
            remaining,
            exceeded,
            retry_after_secs,
        })
    }

    /// Delete all recorded API call history for a removed indexer.
    pub fn delete_indexer_api_calls(&self, indexer_id: &str) -> Result<usize> {
        let conn = self.conn.lock();
        let deleted = conn
            .execute(
                "DELETE FROM indexer_api_calls WHERE indexer_id = ?1",
                params![indexer_id],
            )
            .map_err(db_err)?;
        Ok(deleted)
    }
}

#[cfg(test)]
mod indexer_quota_tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn rolling_window_expiration_and_exact_retry_after() {
        let store = StateStore::open("").unwrap();

        let r1 = store
            .try_reserve_indexer_api_call("idx-1", Some(2), 1, "search", 1_000)
            .unwrap();
        assert!(matches!(
            r1,
            IndexerApiQuotaReservation::Allowed {
                used: 1,
                limit: Some(2),
                window_hours: 1,
                ..
            }
        ));

        let r2 = store
            .try_reserve_indexer_api_call("idx-1", Some(2), 1, "nzb_fetch", 1_050)
            .unwrap();
        assert!(matches!(
            r2,
            IndexerApiQuotaReservation::Allowed {
                used: 2,
                limit: Some(2),
                window_hours: 1,
                ..
            }
        ));

        let r3 = store
            .try_reserve_indexer_api_call("idx-1", Some(2), 1, "search", 1_100)
            .unwrap();
        assert_eq!(
            r3,
            IndexerApiQuotaReservation::Exceeded {
                used: 2,
                limit: 2,
                window_hours: 1,
                retry_after_secs: 3_500,
            }
        );

        let st = store
            .indexer_api_quota_status("idx-1", Some(2), 1, 1_100)
            .unwrap();
        assert_eq!(
            st,
            IndexerApiQuotaStatus {
                used: 2,
                limit: Some(2),
                window_hours: 1,
                remaining: Some(0),
                exceeded: true,
                retry_after_secs: Some(3_500),
            }
        );

        let r_before = store
            .try_reserve_indexer_api_call("idx-1", Some(2), 1, "search", 4_599)
            .unwrap();
        assert_eq!(
            r_before,
            IndexerApiQuotaReservation::Exceeded {
                used: 2,
                limit: 2,
                window_hours: 1,
                retry_after_secs: 1,
            }
        );

        let r_after = store
            .try_reserve_indexer_api_call("idx-1", Some(2), 1, "search", 4_600)
            .unwrap();
        assert!(matches!(
            r_after,
            IndexerApiQuotaReservation::Allowed {
                used: 2,
                limit: Some(2),
                window_hours: 1,
                ..
            }
        ));

        let r_next = store
            .try_reserve_indexer_api_call("idx-1", Some(2), 1, "search", 4_600)
            .unwrap();
        assert_eq!(
            r_next,
            IndexerApiQuotaReservation::Exceeded {
                used: 2,
                limit: 2,
                window_hours: 1,
                retry_after_secs: 50,
            }
        );
    }

    #[test]
    fn atomic_boundary_and_release_reclaims_quota_slot() {
        let store = StateStore::open("").unwrap();

        let r1 = store
            .try_reserve_indexer_api_call("idx-a", Some(3), 24, "search", 10_000)
            .unwrap();
        let r2 = store
            .try_reserve_indexer_api_call("idx-a", Some(3), 24, "search", 10_001)
            .unwrap();
        let r3 = store
            .try_reserve_indexer_api_call("idx-a", Some(3), 24, "search", 10_002)
            .unwrap();
        let row_id_3 = match r3 {
            IndexerApiQuotaReservation::Allowed {
                row_id, used: 3, ..
            } => row_id,
            other => panic!("expected 3rd reservation allowed, got {other:?}"),
        };
        assert!(matches!(
            r1,
            IndexerApiQuotaReservation::Allowed { used: 1, .. }
        ));
        assert!(matches!(
            r2,
            IndexerApiQuotaReservation::Allowed { used: 2, .. }
        ));

        let r4 = store
            .try_reserve_indexer_api_call("idx-a", Some(3), 24, "search", 10_003)
            .unwrap();
        assert!(matches!(
            r4,
            IndexerApiQuotaReservation::Exceeded {
                used: 3,
                limit: 3,
                ..
            }
        ));

        assert!(store.release_indexer_api_call(row_id_3).unwrap());
        assert!(!store.release_indexer_api_call(row_id_3).unwrap());

        let status = store
            .indexer_api_quota_status("idx-a", Some(3), 24, 10_003)
            .unwrap();
        assert_eq!(status.used, 2);
        assert_eq!(status.remaining, Some(1));
        assert!(!status.exceeded);
        assert_eq!(status.retry_after_secs, None);

        let r5 = store
            .try_reserve_indexer_api_call("idx-a", Some(3), 24, "search", 10_004)
            .unwrap();
        assert!(matches!(
            r5,
            IndexerApiQuotaReservation::Allowed { used: 3, .. }
        ));
    }

    #[test]
    fn quota_persists_across_state_store_reopen() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("state.db");

        {
            let store = StateStore::open(&db_path).unwrap();
            assert!(matches!(
                store
                    .try_reserve_indexer_api_call("idx-persist", Some(2), 24, "search", 50_000)
                    .unwrap(),
                IndexerApiQuotaReservation::Allowed { used: 1, .. }
            ));
            assert!(matches!(
                store
                    .try_reserve_indexer_api_call("idx-persist", Some(2), 24, "search", 50_010)
                    .unwrap(),
                IndexerApiQuotaReservation::Allowed { used: 2, .. }
            ));
        }

        let reopened = StateStore::open(&db_path).unwrap();
        let st = reopened
            .indexer_api_quota_status("idx-persist", Some(2), 24, 50_020)
            .unwrap();
        assert_eq!(st.used, 2);
        assert_eq!(st.remaining, Some(0));
        assert!(st.exceeded);
        assert_eq!(st.retry_after_secs, Some(86_380));

        assert!(matches!(
            reopened
                .try_reserve_indexer_api_call("idx-persist", Some(2), 24, "search", 50_020)
                .unwrap(),
            IndexerApiQuotaReservation::Exceeded {
                used: 2,
                limit: 2,
                retry_after_secs: 86_380,
                ..
            }
        ));
    }

    #[test]
    fn widening_window_retains_recent_calls_and_retention_prunes_old_rows() {
        let store = StateStore::open("").unwrap();
        let base = 10_000_000i64;

        assert!(matches!(
            store
                .try_reserve_indexer_api_call("idx-w", Some(5), 1, "search", base)
                .unwrap(),
            IndexerApiQuotaReservation::Allowed { used: 1, .. }
        ));

        let t_2h = base + 7_200;
        assert!(matches!(
            store
                .try_reserve_indexer_api_call("idx-w", Some(5), 1, "search", t_2h)
                .unwrap(),
            IndexerApiQuotaReservation::Allowed { used: 1, .. }
        ));

        let st_24h = store
            .indexer_api_quota_status("idx-w", Some(5), 24, t_2h)
            .unwrap();
        assert_eq!(st_24h.used, 2);
        assert_eq!(st_24h.remaining, Some(3));

        let t_32d = base + 32 * 86_400;
        assert!(matches!(
            store
                .try_reserve_indexer_api_call("idx-w", Some(5), 720, "search", t_32d)
                .unwrap(),
            IndexerApiQuotaReservation::Allowed { used: 1, .. }
        ));
        let st_30d = store
            .indexer_api_quota_status("idx-w", Some(5), 720, t_32d)
            .unwrap();
        assert_eq!(st_30d.used, 1);
    }

    #[test]
    fn delete_indexer_api_calls_and_unlimited_tracking() {
        let store = StateStore::open("").unwrap();

        for i in 0..3 {
            let res = store
                .try_reserve_indexer_api_call("idx-a", None, 24, "search", 1_000 + i)
                .unwrap();
            assert!(matches!(
                res,
                IndexerApiQuotaReservation::Allowed {
                    limit: None,
                    window_hours: 24,
                    ..
                }
            ));
        }
        store
            .try_reserve_indexer_api_call("idx-b", Some(10), 24, "search", 1_005)
            .unwrap();

        let st_a = store
            .indexer_api_quota_status("idx-a", None, 24, 1_010)
            .unwrap();
        assert_eq!(st_a.used, 3);
        assert_eq!(st_a.remaining, None);
        assert!(!st_a.exceeded);
        assert_eq!(st_a.retry_after_secs, None);

        assert_eq!(store.delete_indexer_api_calls("idx-a").unwrap(), 3);
        assert_eq!(
            store
                .indexer_api_quota_status("idx-a", None, 24, 1_010)
                .unwrap()
                .used,
            0
        );
        assert_eq!(
            store
                .indexer_api_quota_status("idx-b", Some(10), 24, 1_010)
                .unwrap()
                .used,
            1
        );
    }

    #[test]
    fn lowered_limit_reports_exact_retry_after_when_used_exceeds_limit() {
        let store = StateStore::open("").unwrap();

        for ts in [1_000i64, 1_600, 2_000] {
            assert!(matches!(
                store
                    .try_reserve_indexer_api_call("idx-lower", Some(3), 1, "search", ts)
                    .unwrap(),
                IndexerApiQuotaReservation::Allowed { .. }
            ));
        }

        // At t=2400 with limit lowered from 3 to 2: expiring t=1000 at t=4600 still leaves 2 >= 2.
        // A slot only opens when the 2nd oldest call (t=1600) expires at t=5200 (retry_after = 2800s).
        let st = store
            .indexer_api_quota_status("idx-lower", Some(2), 1, 2_400)
            .unwrap();
        assert_eq!(st.used, 3);
        assert_eq!(st.limit, Some(2));
        assert_eq!(st.remaining, Some(0));
        assert!(st.exceeded);
        assert_eq!(st.retry_after_secs, Some(2_800));

        assert!(matches!(
            store
                .try_reserve_indexer_api_call("idx-lower", Some(2), 1, "search", 2_400)
                .unwrap(),
            IndexerApiQuotaReservation::Exceeded {
                used: 3,
                limit: 2,
                window_hours: 1,
                retry_after_secs: 2_800,
            }
        ));

        // At t=4600 (after 1st call expires): 2 calls remain >= 2; retry_after = 600s until t=5200.
        assert!(matches!(
            store
                .try_reserve_indexer_api_call("idx-lower", Some(2), 1, "search", 4_600)
                .unwrap(),
            IndexerApiQuotaReservation::Exceeded {
                used: 2,
                limit: 2,
                window_hours: 1,
                retry_after_secs: 600,
            }
        ));

        // At t=5200 (exact retry_after from t=2400): slot opens immediately.
        assert!(matches!(
            store
                .try_reserve_indexer_api_call("idx-lower", Some(2), 1, "search", 5_200)
                .unwrap(),
            IndexerApiQuotaReservation::Allowed {
                used: 2,
                limit: Some(2),
                window_hours: 1,
                ..
            }
        ));
    }
}
