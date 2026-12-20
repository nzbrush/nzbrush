mod history_complete;
mod indexer_quota;
mod orphan_repair;
mod persistence;
pub(super) mod timelines;

pub use indexer_quota::{IndexerApiQuotaReservation, IndexerApiQuotaStatus};

use super::sql::{
    db_err, query_rows, row_to_history, row_to_rss_item, row_to_script_log, row_to_server_stats,
    row_to_warning, HISTORY_SELECT_COLS, UPSERT_SERVER_STATS_SQL,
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
        let (perf_json, trace) = timelines::split(rec.perf_telemetry.clone())?;
        self.write_history(rec, perf_json, trace)
    }

    /// A failed attempt may have a download trace but no completed stage measurements.
    pub fn upsert_history_trace_only(
        &self,
        rec: &HistoryRecord,
        points: &[DownloadInterval],
    ) -> Result<()> {
        let trace = (!points.is_empty())
            .then(|| timelines::encode(points))
            .transpose()?;
        self.write_history(rec, String::new(), trace)
    }

    fn write_history(
        &self,
        rec: &HistoryRecord,
        perf_json: String,
        trace: Option<Vec<u8>>,
    ) -> Result<()> {
        let mut reclaim_candidates = Vec::new();
        {
            let writer = self.conn.lock();
            let conn = writer.unchecked_transaction().map_err(db_err)?;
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
            timelines::replace(&conn, &rec.nzo_id, trace)?;
            if rec.status == "Failed" {
                Self::promote_dupe_backup(&conn, &rec.nzo_id)?;
            }
            conn.commit().map_err(db_err)?;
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

    /// RPC exposes numeric outcomes only. Script names, arguments and output
    /// can contain arbitrary user data and are deliberately not selected.
    pub fn script_outcomes(&self, from: u64, last: u64) -> Result<Vec<(i64, i64, i32)>> {
        let conn = self.read_conn();
        let sql = if last > 0 {
            "SELECT id,finished_at,exit_code FROM script_logs ORDER BY id DESC LIMIT ?2"
        } else {
            "SELECT id,finished_at,exit_code FROM script_logs WHERE id>=?1 ORDER BY id LIMIT ?2"
        };
        let mut rows = query_rows(
            &conn,
            sql,
            params![from, if last > 0 { last.min(1000) } else { 1000 }],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        if last > 0 {
            rows.reverse()
        }
        Ok(rows)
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

    /// RPC custom counters are independent of traffic totals and quota baselines.
    pub fn rpc_reset_volumes(&self, values: &[(String, u64)], now: i64) -> Result<()> {
        self.save_server_reset(&[], values, now)
    }

    pub fn save_server_reset(
        &self,
        stats: &[ServerStatsRecord],
        values: &[(String, u64)],
        now: i64,
    ) -> Result<()> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(db_err)?;
        for stat in stats {
            Self::write_server_stats(&tx, stat)?;
        }
        for (name, bytes) in values {
            tx.execute(
                "INSERT OR REPLACE INTO state_meta(key,value) VALUES (?1,?2),(?3,?4)",
                params![
                    format!("rpc_volume:{name}"),
                    bytes,
                    format!("rpc_reset:{name}"),
                    now
                ],
            )
            .map_err(db_err)?;
        }
        tx.commit().map_err(db_err)
    }

    pub fn upsert_server_stats(&self, stats: &ServerStatsRecord) -> Result<()> {
        Self::write_server_stats(&self.conn.lock(), stats)
    }

    fn write_server_stats(conn: &rusqlite::Connection, stats: &ServerStatsRecord) -> Result<()> {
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
                stats.articles_missing as i64,
                stats.articles_unclassified as i64,
                serde_json::to_string(&stats.volumes).ok(),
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
                    quota_baseline_bytes, articles_missing, articles_unclassified, volume_json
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
                    feed_name, guid, title, url, pub_date, size_bytes, category, status, nzo_id, url_secret_ref, filter_fields
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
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
 if item.filter_fields.is_empty(){None}else{serde_json::to_string(&item.filter_fields).ok()},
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
            "SELECT feed_name, guid, title, url, pub_date, size_bytes, category, status, nzo_id, url_secret_ref, filter_fields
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
}

impl StateStore {
    /// Numeric identifiers for external clients. Keep the same identity through
    /// queue/history transitions. Never recycle identifiers when history is purged.
    pub fn rpc_job_key(&self, id: i32) -> Result<Option<String>> {
        self.read_conn()
            .query_row(
                "SELECT nzo_id FROM rpc_job_ids WHERE rpc_id=?1",
                [id],
                |row| row.get(0),
            )
            .optional()
            .map_err(db_err)
    }

    pub fn rpc_append_id(&self, job: &str, drone: Option<&str>) -> Result<i32> {
        // A poll may have allocated the ID before append returned.
        self.conn
            .lock()
            .query_row(
                "INSERT INTO rpc_job_ids(nzo_id,drone) VALUES (?1,?2)
             ON CONFLICT(nzo_id) DO UPDATE SET drone=COALESCE(rpc_job_ids.drone,excluded.drone)
             RETURNING rpc_id",
                rusqlite::params![job, drone],
                |r| r.get(0),
            )
            .map_err(db_err)
    }
    pub fn rpc_job_refs(&self, jobs: &[String]) -> Result<Vec<super::RpcJobRef>> {
        if jobs.is_empty() {
            return Ok(vec![]);
        }
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(db_err)?;
        let mut ids = {
            let mut lookup=tx.prepare_cached("SELECT rpc_id,drone,shared_output,COALESCE(c.mode,'SCORE'),COALESCE(c.score,0),COALESCE(c.mark,'NONE'),COALESCE(c.backup,0)
                FROM rpc_job_ids LEFT JOIN dupe_candidates c USING(nzo_id) WHERE nzo_id=?1").map_err(db_err)?;
            let mut assign = tx
                .prepare_cached("INSERT INTO rpc_job_ids(nzo_id) VALUES (?1)")
                .map_err(db_err)?;
            let from_row = |r: &rusqlite::Row<'_>| {
                Ok(super::RpcJobRef {
                    parameters: Vec::new(),
                    id: r.get(0)?,
                    drone: r.get(1)?,
                    shared_output: r.get(2)?,
                    mode: r.get(3)?,
                    score: r.get(4)?,
                    mark: r.get(5)?,
                    backup: r.get(6)?,
                })
            };
            jobs.iter()
                .map(|job| {
                    if let Some(existing) = lookup
                        .query_row([job], from_row)
                        .optional()
                        .map_err(db_err)?
                    {
                        return Ok(existing);
                    }
                    assign.execute([job]).map_err(db_err)?;
                    lookup.query_row([job], from_row).map_err(db_err)
                })
                .collect::<Result<Vec<_>>>()?
        };
        // Keep parameters and identities in the same snapshot. Use the input
        // array index so repeated jobs still have distinct response positions.
        {
            let mut stmt = tx
                .prepare_cached(
                    "SELECT j.key,p.name,p.value FROM json_each(?1) j
                 JOIN rpc_pp_params p ON p.nzo_id=j.value ORDER BY j.key,p.name",
                )
                .map_err(db_err)?;
            let mut rows =
                stmt.query([
                    serde_json::to_string(jobs).map_err(|e| NzbError::Storage(e.to_string()))?
                ])
                .map_err(db_err)?;
            while let Some(row) = rows.next().map_err(db_err)? {
                let index: usize = row.get(0).map_err(db_err)?;
                ids[index]
                    .parameters
                    .push((row.get(1).map_err(db_err)?, row.get(2).map_err(db_err)?));
            }
        }
        tx.commit().map_err(db_err)?;
        Ok(ids)
    }
}
