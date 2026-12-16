use super::retry_merge::{
    archive_member_key, evict_planned_files_in_tx, evict_stale_par2_for_replaced_files_in_tx,
    load_pre_retry_job_meta, load_retry_disk_inputs, plan_archive_group_evictions,
    reconcile_retry_password_and_nzb_in_tx, record_replaced_non_par2, scan_retry_disk_context,
    ArchiveMemberKey, DiskRetryContext, RetryPasswordReconcileCtx,
};
use super::sql::{
    canonical_message_id_set, db_err, deduplicate_job_filename, insert_job_file_row,
    insert_job_row, insert_nzb_files_and_segments, is_archive_or_split_member_filename,
    is_same_source_compatible, is_sorted_subset, job_file_from_nzb, normalize_message_id,
    normalized_filename_key, nzb_file_message_id_set, pending_segment_infos,
    persist_job_file_order, query_file_crc_flags, query_rows, refresh_file_metadata_in_tx,
    replace_fetching_job_row, row_to_fetching_job, row_to_job, row_to_job_file, row_to_segment,
    select_non_redundant_nzb_file_indices, update_job_progress_row, update_job_row,
    upsert_file_segments, upsert_job_payload, EncodedJob, EncodedJobProgress, ExistingSegmentInfo,
    JOB_FILE_SELECT_COLS, JOB_SELECT_COLS,
};
use super::*;
use std::collections::HashSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueueMoveTarget<'a> {
    Top,
    Bottom,
    Up,
    Down,
    Before(&'a str),
    After(&'a str),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QueueMoveReport {
    pub updated: usize,
    pub moved: usize,
    pub total: usize,
    pub failed_ids: Vec<String>,
}

#[derive(Debug, Clone)]
struct QueueOrderRow {
    nzo_id: String,
    priority: Priority,
    status: JobStatus,
}

fn load_active_order_rows_in_tx(
    tx: &rusqlite::Transaction<'_>,
) -> Result<(Vec<QueueOrderRow>, Vec<QueueOrderRow>)> {
    let rows = query_rows(
        tx,
        "SELECT nzo_id, priority, status FROM jobs
          WHERE status NOT IN ('Completed', 'Failed', 'Deleted')
          ORDER BY priority DESC, queue_order ASC",
        [],
        |r| {
            let prio_i32: i32 = r.get(1)?;
            let status_s: String = r.get(2)?;
            Ok(QueueOrderRow {
                nzo_id: r.get(0)?,
                priority: Priority::from_i32(prio_i32).unwrap_or(Priority::Normal),
                status: JobStatus::parse(&status_s),
            })
        },
    )?;
    let mut movable = Vec::with_capacity(rows.len());
    let mut postproc = Vec::new();
    for row in rows {
        if row.status.is_postproc() {
            postproc.push(row);
        } else {
            movable.push(row);
        }
    }
    Ok((movable, postproc))
}

fn persist_order_rows_in_tx(
    tx: &rusqlite::Transaction<'_>,
    movable: &[QueueOrderRow],
    postproc: &[QueueOrderRow],
) -> Result<()> {
    let mut stmt = tx
        .prepare_cached("UPDATE jobs SET queue_order = ?2 WHERE nzo_id = ?1")
        .map_err(db_err)?;
    for (idx, row) in movable.iter().chain(postproc.iter()).enumerate() {
        stmt.execute(params![row.nzo_id, (idx + 1) as i64])
            .map_err(db_err)?;
    }
    Ok(())
}

fn has_active_content_hash(conn: &Connection, hash: &str) -> Result<bool> {
    conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM jobs WHERE status NOT IN ('Completed','Failed','Deleted')
            AND content_hash=?1)",
        params![hash],
        |row| row.get(0),
    )
    .map_err(db_err)
}

impl StateStore {
    /// Advisory only: a concurrent enqueue may still win before the final insertion.
    pub fn has_active_content_hash(&self, hash: &str) -> Result<bool> {
        has_active_content_hash(&self.read_conn(), hash)
    }

    pub fn insert_job(&self, job: &JobRecord, nzb: &NzbDocument) -> Result<()> {
        self.insert_new_job(job, nzb, None).map(|_| ())
    }

    /// Recheck the source and active duplicates under the same writer lock as insertion.
    pub fn insert_history_rerun(
        &self,
        source: &str,
        job: &JobRecord,
        nzb: &NzbDocument,
    ) -> Result<bool> {
        self.insert_new_job(job, nzb, Some(source))
    }

    fn insert_new_job(
        &self,
        job: &JobRecord,
        nzb: &NzbDocument,
        source: Option<&str>,
    ) -> Result<bool> {
        let mut created = Vec::new();
        let result = self.prepare_and_insert_job(job, nzb, source, &mut created);
        // The transaction and writer guard have both been dropped here.
        if !matches!(result, Ok(true)) {
            self.reclaim_unreferenced_secret_refs(&created);
        }
        result
    }

    fn prepare_and_insert_job(
        &self,
        job: &JobRecord,
        nzb: &NzbDocument,
        source: Option<&str>,
        created: &mut Vec<String>,
    ) -> Result<bool> {
        let protected_pw = self.protect_password_for_db(job.password.as_deref())?;
        if let Some(pw) = protected_pw
            .as_ref()
            .filter(|pw| Some(pw.as_str()) != job.password.as_deref())
        {
            created.push(pw.clone());
        }
        let hints: Vec<_> = protected_pw.as_deref().into_iter().collect();
        let nzb_xml = secret_lifecycle::protect_nzb_xml_tracking(
            self.secret_store.as_deref(),
            None,
            &hints,
            &nzb.to_xml(),
            &mut Vec::new(),
            Some(created),
        )?;
        let enc = EncodedJob::new(job, protected_pw);
        let mut conn = self.conn.lock();
        if let Some(id) = source {
            let allowed: bool = conn.query_row(
                "SELECT EXISTS (SELECT 1 FROM history h JOIN jobs j USING(nzo_id)
                   JOIN job_payloads p USING(nzo_id) WHERE h.nzo_id=?1 AND h.status IN ('Completed','Failed')
                   AND j.status IN ('Completed','Failed'))",
                params![id], |r| r.get(0)
            ).map_err(db_err)?;
            if !allowed || has_active_content_hash(&conn, &job.content_hash)? {
                return Ok(false);
            }
        }
        let tx = conn.transaction().map_err(db_err)?;
        insert_job_row(&tx, &enc)?;
        upsert_job_payload(&tx, &job.nzo_id, &nzb_xml)?;
        let stats = insert_nzb_files_and_segments(&tx, &job.nzo_id, nzb)?;
        if stats.dropped_duplicate_files > 0 {
            tx.execute(
                "UPDATE jobs SET bytes_total = ?2, bytes_downloaded = MIN(bytes_downloaded, ?2) WHERE nzo_id = ?1",
                params![job.nzo_id, stats.kept_bytes as i64],
            )
            .map_err(db_err)?;
        }
        tx.commit().map_err(db_err)?;
        Ok(true)
    }

    /// Insert a lightweight `Fetching` placeholder job row with empty `nzb_xml` and 0 files/segments.
    pub fn insert_placeholder_job(&self, job: &JobRecord) -> Result<()> {
        let protected_pw = self.protect_password_for_db(job.password.as_deref())?;
        let enc = EncodedJob::new(job, protected_pw);
        let conn = self.conn.lock();
        insert_job_row(&conn, &enc)
    }

    /// Insert a `Fetching` placeholder job along with its raw fetch URL and serialized options
    /// in a single transaction so interrupted URL fetches can be resumed across restarts.
    pub fn insert_placeholder_job_with_fetch(
        &self,
        job: &JobRecord,
        raw_url: &str,
        opts_json: &str,
    ) -> Result<()> {
        let protected_pw = self.protect_password_for_db(job.password.as_deref())?;
        let enc = EncodedJob::new(job, protected_pw);
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(db_err)?;
        insert_job_row(&tx, &enc)?;
        tx.execute(
            "INSERT OR REPLACE INTO pending_fetches (nzo_id, raw_url, opts_json) VALUES (?1, ?2, ?3)",
            params![job.nzo_id, raw_url, opts_json],
        )
        .map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        Ok(())
    }

    /// List all `Fetching` placeholder jobs along with their persisted [`PendingFetch`], if any.
    pub fn list_fetching_jobs_with_urls(&self) -> Result<Vec<(JobRecord, Option<PendingFetch>)>> {
        let conn = self.read_conn();
        let sql = format!(
            "SELECT j.*, pf.raw_url, pf.opts_json
             FROM (SELECT {JOB_SELECT_COLS} FROM jobs WHERE status = 'Fetching') j
             LEFT JOIN pending_fetches pf ON pf.nzo_id = j.nzo_id
             ORDER BY j.queue_order ASC, j.created_at ASC"
        );
        let rows = query_rows(&conn, &sql, [], row_to_fetching_job)?;
        Ok(rows
            .into_iter()
            .map(|(job, pf)| (self.resolve_job(job), pf))
            .collect())
    }

    /// Atomically replace an existing `Fetching` placeholder job with a parsed NZB under the same `nzo_id`.
    /// Returns `Ok(false)` if the placeholder was deleted or is no longer in `Fetching` state.
    pub fn replace_placeholder_job_with_nzb(
        &self,
        job: &JobRecord,
        nzb: &NzbDocument,
    ) -> Result<bool> {
        self.with_secret_reclaim(|reclaim| {
            let mut conn = self.conn.lock();
            let tx = conn.transaction().map_err(db_err)?;
            let current: Option<(String, Option<String>)> = tx
                .query_row(
                    "SELECT status, password FROM jobs WHERE nzo_id = ?1",
                    params![job.nzo_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(db_err)?;
            let Some((status, existing_pw)) = current else {
                return Ok(false);
            };
            if status != JobStatus::Fetching.as_str() {
                return Ok(false);
            }
            if self.secret_store.is_some() {
                secret_lifecycle::collect_pending_fetch_refs_on_conn(&tx, &job.nzo_id, reclaim)?;
            }
            let existing_xml = secret_lifecycle::query_job_opt_col(
                &tx,
                "SELECT nzb_xml FROM job_payloads WHERE nzo_id = ?1",
                &job.nzo_id,
            )?
            .flatten();
            let protected_pw = secret_lifecycle::protect_password_reusing(
                self.secret_store.as_deref(),
                existing_pw.as_deref(),
                job.password.as_deref(),
                reclaim,
            )?;
            let nzb_xml = self.protect_nzb_xml_with_pw_hint(
                existing_xml.as_deref(),
                protected_pw.as_deref(),
                &nzb.to_xml(),
                reclaim,
            )?;
            let enc = EncodedJob::new(job, protected_pw);
            replace_fetching_job_row(&tx, &enc)?;
            upsert_job_payload(&tx, &job.nzo_id, &nzb_xml)?;
            for tbl in ["pending_fetches", "job_segments", "job_files"] {
                tx.execute(&format!("DELETE FROM {tbl} WHERE nzo_id = ?1"), params![job.nzo_id])
                    .map_err(db_err)?;
            }
            let stats = insert_nzb_files_and_segments(&tx, &job.nzo_id, nzb)?;
            if stats.dropped_duplicate_files > 0 {
                tx.execute(
                    "UPDATE jobs SET bytes_total = ?2, bytes_downloaded = MIN(bytes_downloaded, ?2) WHERE nzo_id = ?1",
                    params![job.nzo_id, stats.kept_bytes as i64],
                )
                .map_err(db_err)?;
            }
            tx.commit().map_err(db_err)?;
            Ok(true)
        })
    }

    fn take_placeholder_job_inner(
        &self,
        nzo_id: &str,
        archive_to_retry_sources: bool,
    ) -> Result<Option<JobRecord>> {
        self.with_secret_reclaim(|reclaim| {
            let mut conn = self.conn.lock();
            let tx = conn.transaction().map_err(db_err)?;
            let sql = format!(
                "SELECT {JOB_SELECT_COLS} FROM jobs WHERE nzo_id = ?1 AND status = 'Fetching'"
            );
            let resolved = tx
                .query_row(&sql, params![nzo_id], row_to_job)
                .optional()
                .map_err(db_err)?
                .map(|j| self.resolve_job(j));
            if resolved.is_some() {
                if self.secret_store.is_some() {
                    secret_lifecycle::collect_job_secret_refs_on_conn(&tx, nzo_id, reclaim)?;
                }
                if archive_to_retry_sources {
                    tx.execute(
                        "INSERT OR REPLACE INTO retry_sources (nzo_id, raw_url, opts_json)
                         SELECT nzo_id, raw_url, opts_json FROM pending_fetches WHERE nzo_id = ?1",
                        params![nzo_id],
                    )
                    .map_err(db_err)?;
                }
                tx.execute(
                    "DELETE FROM job_payload_secret_refs WHERE nzo_id = ?1",
                    params![nzo_id],
                )
                .map_err(db_err)?;
                tx.execute(
                    "DELETE FROM job_payloads WHERE nzo_id = ?1",
                    params![nzo_id],
                )
                .map_err(db_err)?;
                tx.execute(
                    "DELETE FROM jobs WHERE nzo_id = ?1 AND status = 'Fetching'",
                    params![nzo_id],
                )
                .map_err(db_err)?;
            }
            tx.commit().map_err(db_err)?;
            Ok(resolved)
        })
    }

    /// Atomically remove and return a placeholder job only if it still exists in `Fetching` state.
    pub fn take_fetching_placeholder_job(&self, nzo_id: &str) -> Result<Option<JobRecord>> {
        self.take_placeholder_job_inner(nzo_id, false)
    }

    /// Like [`Self::take_fetching_placeholder_job`] for a fetch that failed: in the same
    /// transaction the placeholder's replayable request moves to `retry_sources`, so the
    /// History row written next can be retried with the original URL and options.
    pub fn take_failed_fetch_placeholder(&self, nzo_id: &str) -> Result<Option<JobRecord>> {
        self.take_placeholder_job_inner(nzo_id, true)
    }

    /// The replayable request saved for a failed URL attempt, if any.
    pub fn retry_source(&self, nzo_id: &str) -> Result<Option<PendingFetch>> {
        let conn = self.read_conn();
        conn.query_row(
            "SELECT raw_url, opts_json FROM retry_sources WHERE nzo_id = ?1",
            params![nzo_id],
            |r| {
                Ok(PendingFetch {
                    raw_url: r.get(0)?,
                    opts_json: r.get(1)?,
                })
            },
        )
        .optional()
        .map_err(db_err)
    }

    /// Whether a failed History row has the inputs a Retry needs: a retained, unpublished
    /// failed job (its NZB, segment states and working directory) or a replayable URL
    /// request. Publishing moves the output away and removes the working directory, so a
    /// published attempt has nothing left to continue from.
    pub fn history_retry_available(&self, nzo_id: &str) -> Result<bool> {
        let conn = self.read_conn();
        conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM jobs
                            WHERE nzo_id = ?1 AND status = 'Failed' AND published = 0)
                 OR EXISTS (SELECT 1 FROM retry_sources WHERE nzo_id = ?1)",
            params![nzo_id],
            |r| r.get(0),
        )
        .map_err(db_err)
    }

    /// Hand a `Failed` job over to a new public attempt ID for Retry. In one transaction the
    /// job and every row keyed by it (files, segments, restart snapshots, script logs, RSS
    /// links) move to `new_id` and the old History row is removed; the working directory and
    /// verified segments stay where they are. Returns `false` (and changes nothing) unless
    /// `old_id` is an unpublished `Failed` job and `new_id` is unused.
    pub fn rekey_failed_job_for_retry(&self, old_id: &str, new_id: &str) -> Result<bool> {
        let mut reclaim_candidates = Vec::new();
        {
            let mut conn = self.conn.lock();
            let tx = conn.transaction().map_err(db_err)?;
            let status: Option<String> = tx
                .query_row(
                    "SELECT status FROM jobs WHERE nzo_id = ?1 AND published = 0",
                    params![old_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(db_err)?;
            let taken: bool = tx
                .query_row(
                    "SELECT EXISTS (SELECT 1 FROM jobs WHERE nzo_id = ?1)
                         OR EXISTS (SELECT 1 FROM history WHERE nzo_id = ?1)",
                    params![new_id],
                    |r| r.get(0),
                )
                .map_err(db_err)?;
            if status.as_deref() != Some("Failed") || taken {
                return Ok(false);
            }
            if self.secret_store.is_some() {
                secret_lifecycle::collect_history_secret_refs_on_conn(
                    &tx,
                    old_id,
                    &mut reclaim_candidates,
                )?;
            }
            // Children reference `jobs(nzo_id)`; check the keys once every table has moved.
            tx.execute_batch("PRAGMA defer_foreign_keys = ON")
                .map_err(db_err)?;
            for table in [
                "jobs",
                "job_payloads",
                "job_payload_secret_refs",
                "job_files",
                "job_segments",
                "clean_restart_files",
                "clean_restart_par2",
                "postproc_checkpoints",
                "pending_fetches",
                "script_logs",
                "rss_items",
            ] {
                tx.execute(
                    &format!("UPDATE {table} SET nzo_id = ?2 WHERE nzo_id = ?1"),
                    params![old_id, new_id],
                )
                .map_err(db_err)?;
            }
            tx.execute("DELETE FROM history WHERE nzo_id = ?1", params![old_id])
                .map_err(db_err)?;
            tx.commit().map_err(db_err)?;
        }
        self.reclaim_unreferenced_secret_refs(&reclaim_candidates);
        Ok(true)
    }

    /// Hand an unpublished `Failed` job over to a fresh attempt ID directly in `Verifying`
    /// (the post-processing queue) without resetting download segments. In one transaction
    /// the job and its child rows move to `new_id`, stale post-processing checkpoints and
    /// clean-restart snapshots are cleared, the optional password override is applied,
    /// `retry_count` is bumped, and the old History row is removed.
    pub fn rekey_failed_job_for_postproc_retry(
        &self,
        old_id: &str,
        new_id: &str,
        new_password: Option<&str>,
    ) -> Result<bool> {
        self.with_secret_reclaim(|reclaim| {
            let mut conn = self.conn.lock();
            let tx = conn.transaction().map_err(db_err)?;
            let status: Option<String> = tx
                .query_row(
                    "SELECT status FROM jobs WHERE nzo_id = ?1 AND published = 0",
                    params![old_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(db_err)?;
            let taken: bool = tx
                .query_row(
                    "SELECT EXISTS (SELECT 1 FROM jobs WHERE nzo_id = ?1)
                         OR EXISTS (SELECT 1 FROM history WHERE nzo_id = ?1)",
                    params![new_id],
                    |r| r.get(0),
                )
                .map_err(db_err)?;
            if status.as_deref() != Some("Failed") || taken {
                return Ok(false);
            }
            if self.secret_store.is_some() {
                secret_lifecycle::collect_history_secret_refs_on_conn(&tx, old_id, reclaim)?;
            }
            tx.execute_batch("PRAGMA defer_foreign_keys = ON")
                .map_err(db_err)?;
            for table in [
                "jobs",
                "job_payloads",
                "job_payload_secret_refs",
                "job_files",
                "job_segments",
                "clean_restart_files",
                "clean_restart_par2",
                "postproc_checkpoints",
                "pending_fetches",
                "script_logs",
                "rss_items",
            ] {
                tx.execute(
                    &format!("UPDATE {table} SET nzo_id = ?2 WHERE nzo_id = ?1"),
                    params![old_id, new_id],
                )
                .map_err(db_err)?;
            }
            for table in [
                "postproc_checkpoints",
                "clean_restart_files",
                "clean_restart_par2",
            ] {
                tx.execute(
                    &format!("DELETE FROM {table} WHERE nzo_id = ?1"),
                    params![new_id],
                )
                .map_err(db_err)?;
            }
            tx.execute("DELETE FROM history WHERE nzo_id = ?1", params![old_id])
                .map_err(db_err)?;
            Self::finalize_retry_queue_reset_in_tx(
                &tx,
                new_id,
                new_password,
                "Verifying",
                self.secret_store.as_deref(),
                reclaim,
            )?;
            tx.commit().map_err(db_err)?;
            Ok(true)
        })
    }

    pub fn next_queue_order(&self) -> Result<i64> {
        let conn = self.read_conn();
        let max: Option<i64> = conn
            .query_row("SELECT MAX(queue_order) FROM jobs", [], |r| r.get(0))
            .map_err(db_err)?;
        Ok(max.unwrap_or(0) + 1)
    }

    pub fn get_job(&self, nzo_id: &str) -> Result<Option<JobRecord>> {
        let conn = self.read_conn();
        let sql = format!("SELECT {JOB_SELECT_COLS} FROM jobs WHERE nzo_id = ?1");
        let job = conn
            .query_row(&sql, params![nzo_id], row_to_job)
            .optional()
            .map_err(db_err)?;
        Ok(job.map(|j| self.resolve_job(j)))
    }

    pub fn list_active_jobs(&self) -> Result<Vec<JobRecord>> {
        let conn = self.read_conn();
        let sql = format!(
            "SELECT {JOB_SELECT_COLS} FROM jobs
             WHERE status NOT IN ('Completed', 'Failed', 'Deleted')
             ORDER BY priority DESC, queue_order ASC"
        );
        let jobs = query_rows(&conn, &sql, [], row_to_job)?;
        Ok(jobs.into_iter().map(|j| self.resolve_job(j)).collect())
    }

    /// List all jobs that still own their working directory (all active queue jobs plus
    /// retryable `Failed` jobs). Excludes `Completed` and `Deleted` records.
    pub fn list_work_dir_owner_jobs(&self) -> Result<Vec<JobRecord>> {
        let conn = self.read_conn();
        let sql = format!(
            "SELECT {JOB_SELECT_COLS} FROM jobs
             WHERE status NOT IN ('Completed', 'Deleted')
             ORDER BY priority DESC, queue_order ASC"
        );
        let jobs = query_rows(&conn, &sql, [], row_to_job)?;
        Ok(jobs.into_iter().map(|j| self.resolve_job(j)).collect())
    }

    /// Persist worker state without replaying the queue settings captured when the
    /// download started. Users can edit those settings while articles are in flight.
    pub fn update_job_progress(&self, job: &JobRecord) -> Result<()> {
        let enc = EncodedJobProgress::new(job, None);
        update_job_progress_row(&self.conn.lock(), &enc)
    }

    /// Category changes inherit these four settings, never progress or ordering.
    /// If the target category's priority is `Paused` and the job is not already in post-processing
    /// or terminal state, atomically marks `paused = 1` (and `status = 'Paused'` when `Queued`).
    /// If the target category's priority is `Force` and the job is non-terminal, atomically clears
    /// `paused = 0` and transitions `status = 'Paused'` to `'Queued'`.
    pub fn update_job_category(&self, job: &JobRecord) -> Result<bool> {
        self.update_job_category_with_resume(job, false)
    }

    /// Like [`Self::update_job_category`], additionally transitioning `status = 'Paused'` directly
    /// to `'Verifying'` when `job.priority == Priority::Force`, `resume_in_postproc` is `true`, and
    /// `published == 0` (matching `change_job_priority(..., Priority::Force)`).
    pub fn update_job_category_with_resume(
        &self,
        job: &JobRecord,
        resume_in_postproc: bool,
    ) -> Result<bool> {
        let is_paused_prio = job.priority == Priority::Paused;
        let is_force_prio = job.priority == Priority::Force;
        let changed = self
            .conn
            .lock()
            .execute(
                "UPDATE jobs SET
                    category = ?2,
                    priority = CASE
                        WHEN ?6 AND status IN ('Verifying', 'Repairing', 'Unpacking', 'RunningScript', 'Moving', 'Completed', 'Failed', 'Deleted')
                            THEN CASE WHEN priority = ?7 THEN ?8 ELSE priority END
                        ELSE ?3
                    END,
                    pp_level = ?4,
                    script = ?5,
                    paused = CASE
                        WHEN ?6 AND status NOT IN ('Verifying', 'Repairing', 'Unpacking', 'RunningScript', 'Moving', 'Completed', 'Failed', 'Deleted')
                            THEN 1
                        WHEN ?9 AND status NOT IN ('Completed', 'Failed', 'Deleted')
                            THEN 0
                        ELSE paused
                    END,
                    status = CASE
                        WHEN ?6 AND status = 'Queued' THEN 'Paused'
                        WHEN ?9 AND status = 'Paused' THEN
                            CASE WHEN ?10 AND published = 0 THEN 'Verifying' ELSE 'Queued' END
                        ELSE status
                    END,
                    fail_message = CASE
                        WHEN ?9 AND status = 'Paused' THEN ''
                        ELSE fail_message
                    END
                 WHERE nzo_id = ?1",
                params![
                    job.nzo_id,
                    job.category,
                    job.priority.as_i32(),
                    job.pp_level.as_i32(),
                    job.script,
                    is_paused_prio,
                    Priority::Paused.as_i32(),
                    Priority::Normal.as_i32(),
                    is_force_prio,
                    resume_in_postproc,
                ],
            )
            .map_err(db_err)?;
        Ok(changed > 0)
    }

    pub fn set_job_priority(&self, nzo_id: &str, priority: Priority) -> Result<bool> {
        let is_pause = priority == Priority::Paused;
        let is_force = priority == Priority::Force;
        let changed = self
            .conn
            .lock()
            .execute(
                "UPDATE jobs SET priority = ?2,
                paused = CASE WHEN ?3 THEN 1 WHEN ?4 THEN 0 ELSE paused END,
                status = CASE WHEN ?3 AND status = 'Queued' THEN 'Paused'
                              WHEN ?4 AND status = 'Paused' THEN 'Queued'
                              ELSE status END,
                fail_message = CASE WHEN ?4 AND status = 'Paused' THEN '' ELSE fail_message END
             WHERE nzo_id = ?1
               AND (NOT ?3 OR status NOT IN ('Verifying', 'Repairing', 'Unpacking', 'RunningScript', 'Moving', 'Completed', 'Failed', 'Deleted'))",
                params![nzo_id, priority.as_i32(), is_pause, is_force],
            )
            .map_err(db_err)?;
        Ok(changed > 0)
    }

    /// Apply only explicitly edited fields, without racing a worker's state transition.
    pub fn edit_job_options(
        &self,
        nzo_id: &str,
        name: Option<&str>,
        pp: Option<PostProcessLevel>,
        script: Option<&str>,
        password: Option<&str>,
    ) -> Result<bool> {
        self.with_secret_reclaim(|reclaim| {
            let conn = self.conn.lock();
            let protected_pw = if let Some(pw) = password {
                let Some(existing_pw) = secret_lifecycle::query_job_opt_col(
                    &conn,
                    "SELECT password FROM jobs WHERE nzo_id = ?1",
                    nzo_id,
                )?
                else {
                    return Ok(false);
                };
                secret_lifecycle::protect_password_reusing(
                    self.secret_store.as_deref(),
                    existing_pw.as_deref(),
                    Some(pw),
                    reclaim,
                )?
            } else {
                None
            };
            let changed = conn
                .execute(
                    "UPDATE jobs SET name = COALESCE(?2, name), pp_level = COALESCE(?3, pp_level),
                    script = COALESCE(?4, script), password = COALESCE(?5, password)
                 WHERE nzo_id = ?1",
                    params![
                        nzo_id,
                        name,
                        pp.map(PostProcessLevel::as_i32),
                        script,
                        protected_pw.as_deref()
                    ],
                )
                .map_err(db_err)?;
            Ok(changed > 0)
        })
    }

    pub fn update_job(&self, job: &JobRecord) -> Result<()> {
        self.with_secret_reclaim(|reclaim| {
            let conn = self.conn.lock();
            let existing_pw = secret_lifecycle::query_job_opt_col(
                &conn,
                "SELECT password FROM jobs WHERE nzo_id = ?1",
                &job.nzo_id,
            )?
            .flatten();
            let protected_pw = secret_lifecycle::protect_password_reusing(
                self.secret_store.as_deref(),
                existing_pw.as_deref(),
                job.password.as_deref(),
                reclaim,
            )?;
            let enc = EncodedJobProgress::new(job, protected_pw);
            update_job_row(&conn, &enc)
        })
    }

    pub fn delete_job(&self, nzo_id: &str) -> Result<bool> {
        self.with_secret_reclaim(|reclaim| {
            let conn = self.conn.lock();
            let tx = conn.unchecked_transaction().map_err(db_err)?;
            if self.secret_store.is_some() {
                secret_lifecycle::collect_job_secret_refs_on_conn(&tx, nzo_id, reclaim)?;
            }
            tx.execute(
                "DELETE FROM job_payload_secret_refs WHERE nzo_id = ?1",
                params![nzo_id],
            )
            .map_err(db_err)?;
            tx.execute(
                "DELETE FROM job_payloads WHERE nzo_id = ?1",
                params![nzo_id],
            )
            .map_err(db_err)?;
            let changed = tx
                .execute("DELETE FROM jobs WHERE nzo_id = ?1", params![nzo_id])
                .map_err(db_err)?;
            tx.commit().map_err(db_err)?;
            Ok(changed > 0)
        })
    }

    /// Persist the indexer HTTP header password (`X-DNZB-Password`) for a job so it remains
    /// available as a fallback candidate across restarts and retries.
    pub fn set_job_indexer_password(&self, nzo_id: &str, password: &str) -> Result<()> {
        self.with_secret_reclaim(|reclaim| {
            let conn = self.conn.lock();
            let Some(existing_idx_pw) = secret_lifecycle::query_job_opt_col(
                &conn,
                "SELECT indexer_password FROM jobs WHERE nzo_id = ?1",
                nzo_id,
            )?
            else {
                return Ok(());
            };
            let protected = secret_lifecycle::protect_password_reusing(
                self.secret_store.as_deref(),
                existing_idx_pw.as_deref(),
                Some(password),
                reclaim,
            )?;
            conn.execute(
                "UPDATE jobs SET indexer_password = ?2 WHERE nzo_id = ?1",
                params![nzo_id, protected],
            )
            .map_err(db_err)?;
            Ok(())
        })
    }

    /// Retrieve the persisted indexer HTTP header password for a job, if any.
    pub fn get_job_indexer_password(&self, nzo_id: &str) -> Result<Option<String>> {
        let conn = self.read_conn();
        let val: Option<Option<String>> = conn
            .query_row(
                "SELECT indexer_password FROM jobs WHERE nzo_id = ?1",
                params![nzo_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?;
        let raw = val.flatten().filter(|s| !s.is_empty());
        Ok(self.resolve_password_from_db(raw).filter(|s| !s.is_empty()))
    }

    /// Retrieve the persisted NZB XML for a job, if stored and non-empty.
    pub fn get_job_nzb_xml(&self, nzo_id: &str) -> Result<Option<String>> {
        let conn = self.read_conn();
        let val: Option<Option<String>> = conn
            .query_row(
                "SELECT COALESCE(jp.nzb_xml, j.nzb_xml)
                 FROM jobs j
                 LEFT JOIN job_payloads jp ON jp.nzo_id = j.nzo_id
                 WHERE j.nzo_id = ?1",
                params![nzo_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?;
        let raw = val.flatten().filter(|s| !s.is_empty());
        Ok(raw
            .map(|xml| self.resolve_nzb_xml_from_db(&xml))
            .filter(|s| !s.is_empty()))
    }

    pub fn get_job_files(&self, nzo_id: &str) -> Result<Vec<JobFileRecord>> {
        let conn = self.read_conn();
        let sql = format!(
            "SELECT {JOB_FILE_SELECT_COLS} FROM job_files
             WHERE nzo_id = ?1 ORDER BY file_order ASC, file_index ASC"
        );
        query_rows(&conn, &sql, params![nzo_id], row_to_job_file)
    }

    pub fn update_job_file_meta(
        &self,
        nzo_id: &str,
        file_index: usize,
        actual_total_size: Option<u64>,
        declared_crc32: Option<u32>,
        completed: bool,
    ) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "UPDATE job_files SET actual_total_size = COALESCE(?3, actual_total_size),
                                  declared_crc32 = COALESCE(?4, declared_crc32),
                                  completed = ?5
             WHERE nzo_id = ?1 AND file_index = ?2",
            params![
                nzo_id,
                file_index as i64,
                actual_total_size.map(|v| v as i64),
                declared_crc32.map(|v| v as i64),
                completed as i32,
            ],
        )
        .map_err(db_err)?;
        Ok(())
    }

    /// Load persisted `(has_unverified_part_crc, declared_file_crc_conflicted)` flags
    /// for all files of `nzo_id` where either flag is set.
    pub fn get_job_file_crc_flags(&self, nzo_id: &str) -> Result<HashMap<usize, (bool, bool)>> {
        query_file_crc_flags(&self.read_conn(), "job_files", nzo_id)
    }

    /// Monotonically set `has_unverified_part_crc` / `declared_file_crc_conflicted` on `job_files`.
    /// Never clears a previously persisted `true` flag; use [`Self::reset_job_file_crc_flags`]
    /// when all persisted segments for a file are invalidated during disk reconciliation.
    pub fn update_job_file_crc_flags(
        &self,
        nzo_id: &str,
        file_index: usize,
        has_unverified_part_crc: bool,
        declared_file_crc_conflicted: bool,
    ) -> Result<()> {
        if !has_unverified_part_crc && !declared_file_crc_conflicted {
            return Ok(());
        }
        let conn = self.conn.lock();
        conn.execute(
            "UPDATE job_files
             SET has_unverified_part_crc = MAX(has_unverified_part_crc, ?3),
                 declared_file_crc_conflicted = MAX(declared_file_crc_conflicted, ?4)
             WHERE nzo_id = ?1 AND file_index = ?2",
            params![
                nzo_id,
                file_index as i64,
                i32::from(has_unverified_part_crc),
                i32::from(declared_file_crc_conflicted),
            ],
        )
        .map_err(db_err)?;
        Ok(())
    }

    /// Clear persisted CRC flags for a file whose persisted on-disk segments were all invalidated.
    pub fn reset_job_file_crc_flags(&self, nzo_id: &str, file_index: usize) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "UPDATE job_files
             SET has_unverified_part_crc = 0,
                 declared_file_crc_conflicted = 0
             WHERE nzo_id = ?1 AND file_index = ?2",
            params![nzo_id, file_index as i64],
        )
        .map_err(db_err)?;
        Ok(())
    }

    pub fn mark_job_file_deleted(&self, nzo_id: &str, file_index: usize) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "UPDATE job_files SET deleted = 1 WHERE nzo_id = ?1 AND file_index = ?2",
            params![nzo_id, file_index as i64],
        )
        .map_err(db_err)?;
        Ok(())
    }

    /// Update an active `job_files.filename` entry after PAR2 renames an obfuscated file to its
    /// canonical filename on disk, avoiding collisions if another active row already uses `new_filename`.
    pub fn rename_job_file(
        &self,
        nzo_id: &str,
        old_filename: &str,
        new_filename: &str,
    ) -> Result<bool> {
        if old_filename == new_filename || old_filename.is_empty() || new_filename.is_empty() {
            return Ok(false);
        }
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(db_err)?;
        let target_exists: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM job_files WHERE nzo_id = ?1 AND filename = ?2 AND deleted = 0)",
                params![nzo_id, new_filename],
                |r| r.get(0),
            )
            .map_err(db_err)?;
        if target_exists {
            return Ok(false);
        }
        let changed = tx
            .execute(
                "UPDATE job_files SET filename = ?3 WHERE nzo_id = ?1 AND filename = ?2 AND deleted = 0",
                params![nzo_id, old_filename, new_filename],
            )
            .map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        Ok(changed > 0)
    }

    /// Reorder files inside a job (`move_nzf_bulk` API support).
    pub fn reorder_job_files(
        &self,
        nzo_id: &str,
        selected_indices: &[usize],
        target_pos: usize,
    ) -> Result<bool> {
        let files = self.get_job_files(nzo_id)?;
        let active: Vec<usize> = files
            .into_iter()
            .filter(|f| !f.deleted)
            .map(|f| f.file_index)
            .collect();
        if active.is_empty() || selected_indices.is_empty() {
            return Ok(false);
        }
        let sel_set: std::collections::HashSet<usize> = selected_indices.iter().copied().collect();
        let mut moving: Vec<usize> = active
            .iter()
            .copied()
            .filter(|idx| sel_set.contains(idx))
            .collect();
        if moving.is_empty() {
            return Ok(false);
        }
        let mut remaining: Vec<usize> = active
            .into_iter()
            .filter(|idx| !sel_set.contains(idx))
            .collect();
        let insert_at = target_pos.min(remaining.len());
        let mut new_order = Vec::with_capacity(remaining.len() + moving.len());
        new_order.extend_from_slice(&remaining[..insert_at]);
        new_order.append(&mut moving);
        new_order.extend_from_slice(&remaining.split_off(insert_at));

        let mut conn = self.conn.lock();
        persist_job_file_order(&mut conn, nzo_id, &new_order)?;
        Ok(true)
    }

    /// Move selected active files inside a job by direction (`top`, `bottom`, `up`, `down`, or 0-based index) and step `size`.
    pub fn move_job_files_direction(
        &self,
        nzo_id: &str,
        selected_indices: &[usize],
        direction: &str,
        size: usize,
    ) -> Result<bool> {
        let dir = direction.trim().to_ascii_lowercase();
        match dir.as_str() {
            "top" => return self.reorder_job_files(nzo_id, selected_indices, 0),
            "bottom" => return self.reorder_job_files(nzo_id, selected_indices, usize::MAX),
            "up" | "down" => {}
            _ => {
                if let Ok(pos) = dir.parse::<usize>() {
                    return self.reorder_job_files(nzo_id, selected_indices, pos);
                }
                return Ok(false);
            }
        }

        let files = self.get_job_files(nzo_id)?;
        let mut order: Vec<usize> = files
            .into_iter()
            .filter(|f| !f.deleted)
            .map(|f| f.file_index)
            .collect();
        if order.is_empty() || selected_indices.is_empty() {
            return Ok(false);
        }
        let sel: std::collections::HashSet<usize> = selected_indices.iter().copied().collect();
        if !order.iter().any(|idx| sel.contains(idx)) {
            return Ok(false);
        }

        let steps = size.max(1);
        for _ in 0..steps {
            if dir == "up" {
                for i in 1..order.len() {
                    if sel.contains(&order[i]) && !sel.contains(&order[i - 1]) {
                        order.swap(i, i - 1);
                    }
                }
            } else {
                for i in (0..order.len().saturating_sub(1)).rev() {
                    if sel.contains(&order[i]) && !sel.contains(&order[i + 1]) {
                        order.swap(i, i + 1);
                    }
                }
            }
        }

        let mut conn = self.conn.lock();
        persist_job_file_order(&mut conn, nzo_id, &order)?;
        Ok(true)
    }

    /// Sort active jobs by `name`, `size`, `avg_age`/`age`, `priority`, or `cat` and persist `queue_order`.
    pub fn sort_active_jobs(&self, sort_by: &str, ascending: bool) -> Result<bool> {
        let mut jobs = self.list_active_jobs()?;
        if jobs.is_empty() {
            return Ok(true);
        }
        jobs.sort_by(|a, b| {
            let ord = match sort_by.to_ascii_lowercase().as_str() {
                "name" | "filename" => a
                    .name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase()),
                "size" | "bytes" => a.bytes_total.cmp(&b.bytes_total),
                "avg_age" | "age" | "date" => {
                    a.post_date.unwrap_or(0).cmp(&b.post_date.unwrap_or(0))
                }
                "cat" | "category" => a
                    .category
                    .to_ascii_lowercase()
                    .cmp(&b.category.to_ascii_lowercase()),
                "priority" => a.priority.cmp(&b.priority),
                _ => a.queue_order.cmp(&b.queue_order),
            };
            if ascending {
                ord
            } else {
                ord.reverse()
            }
        });
        self.persist_queue_order(&jobs)?;
        Ok(true)
    }

    pub fn persist_queue_order(&self, jobs: &[JobRecord]) -> Result<()> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(db_err)?;
        {
            let mut stmt = tx
                .prepare_cached("UPDATE jobs SET queue_order = ?2 WHERE nzo_id = ?1")
                .map_err(db_err)?;
            for (idx, job) in jobs.iter().enumerate() {
                stmt.execute(params![job.nzo_id, (idx + 1) as i64])
                    .map_err(db_err)?;
            }
        }
        tx.commit().map_err(db_err)
    }

    /// Atomically reorder one movable (`!status.is_postproc()`) queue job inside a single SQLite
    /// transaction. Accepts either a 0-based numeric index into movable jobs or another movable
    /// `nzo_id`. Preserves `(priority DESC, queue_order ASC)` without mutating any job's priority,
    /// and returns `Ok(Some((actual_movable_position, priority_i32)))` or `Ok(None)` if either
    /// source or target is missing, terminal, or in post-processing.
    pub fn switch_movable_job_tx(
        &self,
        nzo_id: &str,
        target: &str,
    ) -> Result<Option<(usize, i32)>> {
        let src_id = nzo_id.trim();
        let tgt = target.trim();
        if src_id.is_empty() || tgt.is_empty() {
            return Ok(None);
        }
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(db_err)?;
        let (mut movable, postproc) = load_active_order_rows_in_tx(&tx)?;
        let Some(cur_pos) = movable.iter().position(|j| j.nzo_id == src_id) else {
            return Ok(None);
        };
        let target_index = if let Ok(idx) = tgt.parse::<usize>() {
            idx
        } else if let Some(other_pos) = movable.iter().position(|j| j.nzo_id == tgt) {
            other_pos
        } else {
            return Ok(None);
        };
        let item = movable.remove(cur_pos);
        let prio_i32 = item.priority.as_i32();
        let moved_id = item.nzo_id.clone();
        let insert_at = target_index.min(movable.len());
        movable.insert(insert_at, item);
        movable.sort_by_key(|a| std::cmp::Reverse(a.priority.as_i32()));
        let actual_pos = movable
            .iter()
            .position(|j| j.nzo_id == moved_id)
            .unwrap_or(insert_at);
        persist_order_rows_in_tx(&tx, &movable, &postproc)?;
        tx.commit().map_err(db_err)?;
        Ok(Some((actual_pos, prio_i32)))
    }

    /// Atomically move one or more movable (`!status.is_postproc()`) queue jobs within their
    /// priority tier(s) inside a single SQLite transaction, preserving relative queue order for
    /// multi-select operations and never mutating any job's priority.
    pub fn move_movable_jobs_tx(
        &self,
        ids: &[&str],
        target: QueueMoveTarget<'_>,
    ) -> Result<std::result::Result<QueueMoveReport, String>> {
        let mut unique_ids: Vec<&str> = Vec::with_capacity(ids.len());
        let mut seen_req: HashSet<&str> = HashSet::with_capacity(ids.len());
        for &raw_id in ids {
            let id = raw_id.trim();
            if !id.is_empty() && seen_req.insert(id) {
                unique_ids.push(id);
            }
        }
        let total = unique_ids.len();
        if total == 0 {
            return Ok(Ok(QueueMoveReport::default()));
        }

        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(db_err)?;
        let (mut movable, postproc) = load_active_order_rows_in_tx(&tx)?;
        let before_pos: HashMap<String, usize> = movable
            .iter()
            .enumerate()
            .map(|(idx, r)| (r.nzo_id.clone(), idx))
            .collect();
        let prio_by_id: HashMap<&str, Priority> = movable
            .iter()
            .map(|r| (r.nzo_id.as_str(), r.priority))
            .collect();

        let mut updated = 0usize;
        let mut failed_ids: Vec<String> = Vec::new();
        let mut valid_set: HashSet<&str> = HashSet::with_capacity(total);

        match target {
            QueueMoveTarget::Before(raw_anchor) | QueueMoveTarget::After(raw_anchor) => {
                let anchor_id = raw_anchor.trim();
                let Some(&anchor_prio) = prio_by_id.get(anchor_id) else {
                    return Ok(Err(
                        "Target queue job is unavailable or in post-processing".to_string()
                    ));
                };
                let mut prio_mismatch_count = 0usize;
                for &id in &unique_ids {
                    match prio_by_id.get(id) {
                        Some(&p) if p == anchor_prio => {
                            valid_set.insert(id);
                            updated += 1;
                        }
                        Some(_) => {
                            prio_mismatch_count += 1;
                            failed_ids.push(id.to_string());
                        }
                        None => {
                            failed_ids.push(id.to_string());
                        }
                    }
                }
                drop(prio_by_id);
                if updated == 0 && prio_mismatch_count > 0 {
                    return Ok(Err(
                        "Cannot reorder across different priority tiers; change priority first"
                            .to_string(),
                    ));
                }
                // An anchor inside the selected moving set is a no-op so multi-select drops
                // onto any member of the selection never flip their relative queue order.
                if !valid_set.contains(anchor_id) && !valid_set.is_empty() {
                    let mut extracted = Vec::with_capacity(valid_set.len());
                    let mut remaining = Vec::with_capacity(movable.len());
                    for row in movable {
                        if valid_set.contains(row.nzo_id.as_str()) {
                            extracted.push(row);
                        } else {
                            remaining.push(row);
                        }
                    }
                    let anchor_pos = remaining
                        .iter()
                        .position(|r| r.nzo_id == anchor_id)
                        .expect("anchor_id remains in remaining");
                    let insert_pos = match target {
                        QueueMoveTarget::Before(_) => anchor_pos,
                        QueueMoveTarget::After(_) => anchor_pos + 1,
                        _ => unreachable!(),
                    };
                    remaining.splice(insert_pos..insert_pos, extracted);
                    movable = remaining;
                }
            }
            QueueMoveTarget::Top
            | QueueMoveTarget::Bottom
            | QueueMoveTarget::Up
            | QueueMoveTarget::Down => {
                for &id in &unique_ids {
                    if prio_by_id.contains_key(id) {
                        valid_set.insert(id);
                        updated += 1;
                    } else {
                        failed_ids.push(id.to_string());
                    }
                }
                drop(prio_by_id);
                if !valid_set.is_empty() {
                    let mut tier_start = 0usize;
                    while tier_start < movable.len() {
                        let tier_prio = movable[tier_start].priority.as_i32();
                        let mut tier_end = tier_start + 1;
                        while tier_end < movable.len()
                            && movable[tier_end].priority.as_i32() == tier_prio
                        {
                            tier_end += 1;
                        }
                        let tier = &mut movable[tier_start..tier_end];
                        match target {
                            QueueMoveTarget::Top => {
                                let mut selected = Vec::new();
                                let mut unselected = Vec::with_capacity(tier.len());
                                for row in tier.iter().cloned() {
                                    if valid_set.contains(row.nzo_id.as_str()) {
                                        selected.push(row);
                                    } else {
                                        unselected.push(row);
                                    }
                                }
                                if !selected.is_empty() && !unselected.is_empty() {
                                    selected.extend(unselected);
                                    tier.clone_from_slice(&selected);
                                }
                            }
                            QueueMoveTarget::Bottom => {
                                let mut unselected = Vec::with_capacity(tier.len());
                                let mut selected = Vec::new();
                                for row in tier.iter().cloned() {
                                    if valid_set.contains(row.nzo_id.as_str()) {
                                        selected.push(row);
                                    } else {
                                        unselected.push(row);
                                    }
                                }
                                if !selected.is_empty() && !unselected.is_empty() {
                                    unselected.extend(selected);
                                    tier.clone_from_slice(&unselected);
                                }
                            }
                            QueueMoveTarget::Up => {
                                for i in 1..tier.len() {
                                    if valid_set.contains(tier[i].nzo_id.as_str())
                                        && !valid_set.contains(tier[i - 1].nzo_id.as_str())
                                    {
                                        tier.swap(i, i - 1);
                                    }
                                }
                            }
                            QueueMoveTarget::Down => {
                                for i in (0..tier.len().saturating_sub(1)).rev() {
                                    if valid_set.contains(tier[i].nzo_id.as_str())
                                        && !valid_set.contains(tier[i + 1].nzo_id.as_str())
                                    {
                                        tier.swap(i, i + 1);
                                    }
                                }
                            }
                            QueueMoveTarget::Before(_) | QueueMoveTarget::After(_) => {
                                unreachable!()
                            }
                        }
                        tier_start = tier_end;
                    }
                }
            }
        }

        let moved = movable
            .iter()
            .enumerate()
            .filter(|&(new_idx, row)| {
                valid_set.contains(row.nzo_id.as_str())
                    && before_pos.get(&row.nzo_id).copied() != Some(new_idx)
            })
            .count();
        if moved > 0 {
            persist_order_rows_in_tx(&tx, &movable, &postproc)?;
            tx.commit().map_err(db_err)?;
        }
        Ok(Ok(QueueMoveReport {
            updated,
            moved,
            total,
            failed_ids,
        }))
    }

    pub fn get_file_segments(
        &self,
        nzo_id: &str,
        file_index: usize,
    ) -> Result<Vec<JobSegmentRecord>> {
        let conn = self.read_conn();
        query_rows(
            &conn,
            "SELECT nzo_id, file_index, seg_number, message_id, declared_bytes, state,
                    offset, decoded_len, crc32, attempts
             FROM job_segments
             WHERE nzo_id = ?1 AND file_index = ?2
             ORDER BY seg_number ASC",
            params![nzo_id, file_index as i64],
            row_to_segment,
        )
    }

    /// A remote-only pre-check cannot determine whether a resumed job is viable.
    /// The download pipeline reconciles these records with the actual files on disk.
    pub fn has_resume_progress(&self, nzo_id: &str) -> Result<bool> {
        let work_dir_str: Option<String> = {
            let conn = self.read_conn();
            let has_db_progress: bool = conn
                .query_row(
                    "SELECT EXISTS (SELECT 1 FROM postproc_checkpoints WHERE nzo_id = ?1)
                     OR EXISTS (SELECT 1 FROM job_segments WHERE nzo_id = ?1 AND state = 'verified')
                     OR EXISTS (SELECT 1 FROM jobs WHERE nzo_id = ?1 AND (recovered_incomplete != 0 OR bytes_downloaded > 0))",
                    params![nzo_id],
                    |row| row.get(0),
                )
                .map_err(db_err)?;
            if has_db_progress {
                return Ok(true);
            }
            conn.query_row(
                "SELECT work_dir FROM jobs WHERE nzo_id = ?1",
                params![nzo_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(db_err)?
        };
        if let Some(wd) = work_dir_str {
            let p = Path::new(&wd);
            if p.is_dir() {
                if let Ok(rd) = std::fs::read_dir(p) {
                    if rd.flatten().any(|e| {
                        let name = e.file_name();
                        let s = name.to_string_lossy();
                        !s.starts_with("__nzbrush_") && !s.starts_with("._nzbrush_")
                    }) {
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    }

    pub fn get_verified_segments_for_file(
        &self,
        nzo_id: &str,
        file_index: usize,
    ) -> Result<Vec<VerifiedSegmentRecord>> {
        let segs = self.get_file_segments(nzo_id, file_index)?;
        Ok(segs
            .into_iter()
            .filter(|s| s.state == SegmentState::Verified)
            .filter_map(|s| {
                Some(VerifiedSegmentRecord {
                    seg_number: s.seg_number,
                    offset: s.offset?,
                    len: s.decoded_len?,
                    crc32: s.crc32?,
                })
            })
            .collect())
    }

    pub fn mark_segment_verified(
        &self,
        nzo_id: &str,
        file_index: usize,
        seg_number: u32,
        offset: u64,
        decoded_len: u64,
        crc32: u32,
    ) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "UPDATE job_segments
             SET state = 'verified', offset = ?4, decoded_len = ?5, crc32 = ?6
             WHERE nzo_id = ?1 AND file_index = ?2 AND seg_number = ?3",
            params![
                nzo_id,
                file_index as i64,
                seg_number as i64,
                offset as i64,
                decoded_len as i64,
                crc32 as i64,
            ],
        )
        .map_err(db_err)?;
        Ok(())
    }

    /// Batch-commit verified segments and increment `jobs.bytes_downloaded` in one SQLite transaction.
    pub fn mark_segments_verified_batch(
        &self,
        nzo_id: &str,
        file_index: usize,
        updates: &[(u32, u64, u64, u32)],
        delta_job_bytes: u64,
    ) -> Result<()> {
        if updates.is_empty() && delta_job_bytes == 0 {
            return Ok(());
        }
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(db_err)?;
        if !updates.is_empty() {
            let mut stmt = tx
                .prepare_cached(
                    "UPDATE job_segments
                     SET state = 'verified', offset = ?4, decoded_len = ?5, crc32 = ?6
                     WHERE nzo_id = ?1 AND file_index = ?2 AND seg_number = ?3",
                )
                .map_err(db_err)?;
            for &(seg_number, offset, decoded_len, crc32) in updates {
                stmt.execute(params![
                    nzo_id,
                    file_index as i64,
                    seg_number as i64,
                    offset as i64,
                    decoded_len as i64,
                    crc32 as i64,
                ])
                .map_err(db_err)?;
            }
        }
        if delta_job_bytes > 0 {
            tx.execute(
                "UPDATE jobs SET bytes_downloaded = MIN(bytes_total, bytes_downloaded + ?2) WHERE nzo_id = ?1",
                params![nzo_id, delta_job_bytes as i64],
            )
            .map_err(db_err)?;
        }
        tx.commit().map_err(db_err)?;
        Ok(())
    }

    /// Batch-update non-verified segment states in one SQLite transaction.
    pub fn mark_segments_state_batch(
        &self,
        nzo_id: &str,
        file_index: usize,
        updates: &[(u32, SegmentState, u32)],
    ) -> Result<()> {
        if updates.is_empty() {
            return Ok(());
        }
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(db_err)?;
        {
            let mut stmt = tx
                .prepare_cached(
                    "UPDATE job_segments SET state = ?4, attempts = ?5
                     WHERE nzo_id = ?1 AND file_index = ?2 AND seg_number = ?3",
                )
                .map_err(db_err)?;
            for &(seg_number, state, attempts) in updates {
                stmt.execute(params![
                    nzo_id,
                    file_index as i64,
                    seg_number as i64,
                    state.as_str(),
                    attempts as i64,
                ])
                .map_err(db_err)?;
            }
        }
        tx.commit().map_err(db_err)?;
        Ok(())
    }

    fn check_retry_eligible_in_tx(
        tx: &rusqlite::Transaction<'_>,
        nzo_id: &str,
        allowed_statuses: &[&str],
    ) -> Result<std::result::Result<String, String>> {
        let row: Option<(String, i32)> = tx
            .query_row(
                "SELECT status, published FROM jobs WHERE nzo_id = ?1",
                params![nzo_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(db_err)?;
        let Some((status, published)) = row else {
            return Ok(Err("No such job".into()));
        };
        if published != 0 {
            return Ok(Err(
                "Files were already published; retry with a replacement NZB".into(),
            ));
        }
        if !allowed_statuses.contains(&status.as_str()) {
            return Ok(Err(format!("Job is {status}, not a failed attempt")));
        }
        Ok(Ok(status))
    }

    fn load_retry_disk_context(&self, nzo_id: &str) -> Result<DiskRetryContext> {
        let inputs = {
            let conn = self.read_conn();
            load_retry_disk_inputs(&conn, nzo_id)?
        };
        Ok(match inputs {
            Some((work_dir, existing_files)) => scan_retry_disk_context(&work_dir, &existing_files),
            None => DiskRetryContext::empty(),
        })
    }

    fn merge_retry_nzb_in_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        nzo_id: &str,
        new_nzb: &NzbDocument,
        new_password: Option<&str>,
        clear_postproc_checkpoint: bool,
        disk_ctx: &DiskRetryContext,
    ) -> Result<(usize, Vec<String>, Vec<String>)> {
        let secret_store = self.secret_store.as_deref();
        let mut reclaim_candidates = Vec::new();
        let files_sql = format!(
            "SELECT {JOB_FILE_SELECT_COLS} FROM job_files
             WHERE nzo_id = ?1 ORDER BY file_order ASC, file_index ASC"
        );
        let existing_files: Vec<JobFileRecord> =
            query_rows(tx, &files_sql, params![nzo_id], row_to_job_file)?;
        let pre_meta = load_pre_retry_job_meta(tx, nzo_id, secret_store)?;
        let mut existing_files_by_fidx: HashMap<usize, JobFileRecord> = existing_files
            .iter()
            .cloned()
            .map(|f| (f.file_index, f))
            .collect();
        let kept_new_indices = select_non_redundant_nzb_file_indices(&new_nzb.files);
        let mut new_nzb_used_lower: HashSet<String> =
            HashSet::with_capacity(kept_new_indices.len());
        let existing_segment_rows: Vec<(usize, ExistingSegmentInfo)> = query_rows(
            tx,
            "SELECT file_index, seg_number, message_id, declared_bytes, state
             FROM job_segments
             WHERE nzo_id = ?1
             ORDER BY file_index ASC, seg_number ASC",
            params![nzo_id],
            |r| {
                let st: String = r.get(4)?;
                Ok((
                    r.get::<_, i64>(0)? as usize,
                    ExistingSegmentInfo {
                        seg_number: r.get::<_, i64>(1)? as u32,
                        message_id: r.get(2)?,
                        declared_bytes: r.get::<_, i64>(3)? as u64,
                        state: SegmentState::parse(&st),
                    },
                ))
            },
        )?;
        let mut existing_segs_by_fidx: HashMap<usize, Vec<ExistingSegmentInfo>> = HashMap::new();
        for (fidx, seg_info) in existing_segment_rows {
            existing_segs_by_fidx
                .entry(fidx)
                .or_default()
                .push(seg_info);
        }

        let eviction_plan = plan_archive_group_evictions(
            disk_ctx,
            &existing_files,
            &existing_segs_by_fidx,
            new_nzb,
            &kept_new_indices,
        );
        let mut replaced_non_par2_names: HashSet<String> = HashSet::new();
        let mut replaced_non_par2_stems: HashSet<String> = HashSet::new();
        for ef in &existing_files {
            if !ef.deleted
                && eviction_plan.evicted_fidxs.contains(&ef.file_index)
                && !disk_ctx.is_par2(ef)
            {
                record_replaced_non_par2(
                    &ef.filename,
                    &mut replaced_non_par2_names,
                    &mut replaced_non_par2_stems,
                );
            }
        }
        let mut replaced_filenames = evict_planned_files_in_tx(
            tx,
            nzo_id,
            &existing_files,
            &eviction_plan.evicted_fidxs,
            &mut existing_files_by_fidx,
            &mut existing_segs_by_fidx,
        )?;
        if eviction_plan.all_active_existing_replaced && !new_nzb.content_hash.is_empty() {
            tx.execute(
                "UPDATE jobs SET content_hash = ?2 WHERE nzo_id = ?1",
                params![nzo_id, new_nzb.content_hash],
            )
            .map_err(db_err)?;
        }

        let mut by_name: HashMap<String, usize> =
            HashMap::with_capacity(existing_files_by_fidx.len());
        let mut by_name_lower: HashMap<String, usize> =
            HashMap::with_capacity(existing_files_by_fidx.len());
        let mut by_member_key: HashMap<ArchiveMemberKey, usize> =
            HashMap::with_capacity(existing_files_by_fidx.len());
        let mut used_lower: HashSet<String> = HashSet::with_capacity(existing_files_by_fidx.len());
        for f in &existing_files {
            if eviction_plan.evicted_fidxs.contains(&f.file_index) {
                continue;
            }
            let key = normalized_filename_key(&f.filename);
            used_lower.insert(key.clone());
            if !f.deleted || !by_name.contains_key(&f.filename) {
                by_name.insert(f.filename.clone(), f.file_index);
            }
            if !f.deleted || !by_name_lower.contains_key(&key) {
                by_name_lower.insert(key, f.file_index);
            }
            if !f.deleted {
                let mkey = archive_member_key(&f.filename);
                if mkey.is_structured() {
                    by_member_key.entry(mkey).or_insert(f.file_index);
                }
            }
        }
        let mut existing_msg_id_sets: Vec<(Vec<String>, usize, String)> =
            Vec::with_capacity(existing_segs_by_fidx.len());
        for f in &existing_files {
            if f.deleted || eviction_plan.evicted_fidxs.contains(&f.file_index) {
                continue;
            }
            if let Some(segs) = existing_segs_by_fidx.get(&f.file_index) {
                if let Some(sig) =
                    canonical_message_id_set(segs.iter().map(|s| s.message_id.as_str()))
                {
                    existing_msg_id_sets.push((sig, f.file_index, f.filename.clone()));
                }
            }
        }
        let existing_total_ids: usize = existing_msg_id_sets.iter().map(|(s, _, _)| s.len()).sum();
        let mut existing_by_msg_id: HashMap<&str, Vec<usize>> =
            HashMap::with_capacity(existing_total_ids);
        for (entry_idx, (sig, _, _)) in existing_msg_id_sets.iter().enumerate() {
            for id in sig {
                existing_by_msg_id
                    .entry(id.as_str())
                    .or_default()
                    .push(entry_idx);
            }
        }
        let mut next_fidx = existing_files_by_fidx
            .keys()
            .copied()
            .map(|i| i + 1)
            .max()
            .unwrap_or(0);

        let (kept_par2_indices, kept_non_par2_indices): (Vec<usize>, Vec<usize>) = kept_new_indices
            .iter()
            .copied()
            .partition(|&idx| new_nzb.files[idx].is_par2());

        let mut added_segments = 0usize;
        {
            let mut upsert_seg_stmt = tx
                .prepare_cached(
                    "INSERT INTO job_segments (
                        nzo_id, file_index, seg_number, message_id, declared_bytes, state
                     ) VALUES (?1, ?2, ?3, ?4, ?5, 'pending')
                     ON CONFLICT(nzo_id, file_index, seg_number) DO UPDATE SET
                        message_id = excluded.message_id,
                        declared_bytes = excluded.declared_bytes,
                        state = 'pending',
                        attempts = 0
                     WHERE job_segments.state != 'verified'",
                )
                .map_err(db_err)?;

            for (pass_indices, is_par2_pass) in
                [(&kept_non_par2_indices, false), (&kept_par2_indices, true)]
            {
                if is_par2_pass
                    && (!replaced_non_par2_names.is_empty() || !replaced_non_par2_stems.is_empty())
                {
                    let incoming_par2_msg_ids: HashSet<&str> = kept_par2_indices
                        .iter()
                        .flat_map(|&idx| new_nzb.files[idx].segments.iter())
                        .map(|s| normalize_message_id(&s.message_id))
                        .filter(|m| !m.is_empty())
                        .collect();
                    let (stale_par2_fidxs, stale_par2_names) =
                        evict_stale_par2_for_replaced_files_in_tx(
                            tx,
                            nzo_id,
                            &existing_files,
                            disk_ctx,
                            &replaced_non_par2_names,
                            &replaced_non_par2_stems,
                            &incoming_par2_msg_ids,
                            &mut existing_files_by_fidx,
                            &mut existing_segs_by_fidx,
                        )?;
                    if !stale_par2_fidxs.is_empty() {
                        for name in stale_par2_names {
                            if !replaced_filenames.contains(&name) {
                                replaced_filenames.push(name);
                            }
                        }
                        by_name.retain(|_, fidx| !stale_par2_fidxs.contains(fidx));
                        by_name_lower.retain(|_, fidx| !stale_par2_fidxs.contains(fidx));
                        by_member_key.retain(|_, fidx| !stale_par2_fidxs.contains(fidx));
                        used_lower = existing_files_by_fidx
                            .values()
                            .map(|f| normalized_filename_key(&f.filename))
                            .collect();
                    }
                }

                for &idx in pass_indices {
                    let file = &new_nzb.files[idx];
                    if let Some(msg_id_set) = nzb_file_message_id_set(file) {
                        if let Some((matched_fidx, existing_filename)) = msg_id_set
                            .first()
                            .and_then(|first_id| existing_by_msg_id.get(first_id.as_str()))
                            .and_then(|candidates| {
                                candidates.iter().find_map(|&entry_idx| {
                                    let (existing_sig, existing_fidx, existing_name) =
                                        &existing_msg_id_sets[entry_idx];
                                    (existing_files_by_fidx.contains_key(existing_fidx)
                                        && is_sorted_subset(&msg_id_set, existing_sig))
                                    .then_some((*existing_fidx, existing_name.as_str()))
                                })
                            })
                        {
                            if let Some(ef) = existing_files_by_fidx.get_mut(&matched_fidx) {
                                refresh_file_metadata_in_tx(tx, nzo_id, ef, file, None)?;
                            }
                            // Already covered (exact or strict subset) by a non-deleted file in this
                            // job. Reserve its existing filename in `new_nzb_used_lower` so any
                            // distinct later same-named file in `new_nzb` maps to the next dedup slot.
                            new_nzb_used_lower.insert(normalized_filename_key(existing_filename));
                            continue;
                        }
                    }
                    let candidate_name =
                        deduplicate_job_filename(&file.filename, &mut new_nzb_used_lower);
                    let candidate_key = normalized_filename_key(&candidate_name);
                    let file_member_key = archive_member_key(&candidate_name);
                    let matched_existing = by_name
                        .get(&candidate_name)
                        .copied()
                        .or_else(|| {
                            file_member_key
                                .is_structured()
                                .then(|| by_member_key.get(&file_member_key).copied())
                                .flatten()
                        })
                        .or_else(|| {
                            (file.is_par2() || is_archive_or_split_member_filename(&file.filename))
                                .then(|| by_name_lower.get(&candidate_key).copied())
                                .flatten()
                        });

                    if let Some(existing_fidx) = matched_existing {
                        let existing_file = existing_files_by_fidx.get(&existing_fidx).cloned();
                        let existing_segs = existing_segs_by_fidx
                            .get(&existing_fidx)
                            .map(Vec::as_slice)
                            .unwrap_or(&[]);

                        let is_deleted = existing_file.as_ref().is_some_and(|f| f.deleted);
                        let all_existing_verified = !existing_segs.is_empty()
                            && existing_segs
                                .iter()
                                .all(|s| s.state == SegmentState::Verified);
                        let is_complete_verified = all_existing_verified
                            || existing_file
                                .as_ref()
                                .is_some_and(|f| f.completed && existing_segs.is_empty());
                        let existing_was_par2 =
                            existing_file.as_ref().is_some_and(|f| disk_ctx.is_par2(f));
                        let is_par2 = existing_was_par2 || file.is_par2();
                        let same_source_ok =
                            !is_deleted && is_same_source_compatible(existing_segs, file);

                        if same_source_ok {
                            // Case 2: Same-source compatible merge — preserve verified segments,
                            // upsert missing/non-verified segments as pending, and refresh metadata.
                            let file_changed = upsert_file_segments(
                                &mut upsert_seg_stmt,
                                nzo_id,
                                existing_fidx,
                                &file.segments,
                            )?;
                            added_segments += file_changed;
                            let sum_declared_bytes: i64 = tx
                                .query_row(
                                    "SELECT COALESCE(SUM(declared_bytes), 0)
                                     FROM job_segments WHERE nzo_id = ?1 AND file_index = ?2",
                                    params![nzo_id, existing_fidx as i64],
                                    |r| r.get(0),
                                )
                                .map_err(db_err)?;
                            if let Some(ef) = existing_files_by_fidx.get_mut(&existing_fidx) {
                                refresh_file_metadata_in_tx(
                                    tx,
                                    nzo_id,
                                    ef,
                                    file,
                                    Some((sum_declared_bytes, file_changed > 0)),
                                )?;
                            }
                            let seg_entry = existing_segs_by_fidx.entry(existing_fidx).or_default();
                            for seg in &file.segments {
                                if let Some(es) =
                                    seg_entry.iter_mut().find(|s| s.seg_number == seg.number)
                                {
                                    if es.state != SegmentState::Verified {
                                        es.message_id = seg.message_id.clone();
                                        es.declared_bytes = seg.bytes;
                                        es.state = SegmentState::Pending;
                                    }
                                } else {
                                    seg_entry.push(ExistingSegmentInfo {
                                        seg_number: seg.number,
                                        message_id: seg.message_id.clone(),
                                        declared_bytes: seg.bytes,
                                        state: SegmentState::Pending,
                                    });
                                }
                            }
                            continue;
                        } else if is_deleted || (is_complete_verified && is_par2) {
                            // Case 1: Deleted file, or an already-complete verified PAR2 file
                            // that survived Pass-1 stale-PAR2 eviction — preserve it and fall
                            // through to allocate a fresh file_index.
                        } else {
                            // Case 3: Incompatible replacement of any non-deleted non-PAR2 file
                            // (incomplete or already completed) or incomplete PAR2 file — cleanly
                            // replace segments and metadata in place, mark the stale file for
                            // on-disk deletion, and record replaced non-PAR2 names/stems so
                            // decoupled PAR2 eviction drops any stale PAR2 before Pass 2.
                            let fidx_i64 = existing_fidx as i64;
                            let old_fname = existing_file
                                .as_ref()
                                .map(|ef| ef.filename.clone())
                                .unwrap_or_else(|| candidate_name.clone());
                            let old_key = normalized_filename_key(&old_fname);
                            let new_fname = if candidate_key != old_key
                                && !used_lower.contains(&candidate_key)
                            {
                                candidate_name.clone()
                            } else {
                                old_fname.clone()
                            };

                            tx.execute(
                                "DELETE FROM job_segments WHERE nzo_id = ?1 AND file_index = ?2",
                                params![nzo_id, fidx_i64],
                            )
                            .map_err(db_err)?;
                            tx.execute(
                                "DELETE FROM clean_restart_files WHERE nzo_id = ?1 AND file_index = ?2",
                                params![nzo_id, fidx_i64],
                            )
                            .map_err(db_err)?;
                            added_segments += upsert_file_segments(
                                &mut upsert_seg_stmt,
                                nzo_id,
                                existing_fidx,
                                &file.segments,
                            )?;
                            let sum_declared_bytes: i64 = tx
                                .query_row(
                                    "SELECT COALESCE(SUM(declared_bytes), 0)
                                     FROM job_segments WHERE nzo_id = ?1 AND file_index = ?2",
                                    params![nzo_id, fidx_i64],
                                    |r| r.get(0),
                                )
                                .map_err(db_err)?;
                            let groups_json =
                                serde_json::to_string(&file.groups).unwrap_or_else(|_| "[]".into());
                            tx.execute(
                                "UPDATE job_files
                                 SET filename = ?10, subject = ?3, poster = ?4, post_date = ?5,
                                     declared_bytes = ?6, actual_total_size = NULL,
                                     declared_crc32 = NULL, groups_json = ?7, is_par2 = ?8,
                                     is_par2_recovery = ?9, completed = 0, deleted = 0,
                                     has_unverified_part_crc = 0, declared_file_crc_conflicted = 0
                                 WHERE nzo_id = ?1 AND file_index = ?2",
                                params![
                                    nzo_id,
                                    fidx_i64,
                                    file.subject,
                                    file.poster,
                                    file.date,
                                    sum_declared_bytes,
                                    groups_json,
                                    file.is_par2() as i32,
                                    file.is_par2_recovery_volume() as i32,
                                    new_fname,
                                ],
                            )
                            .map_err(db_err)?;

                            if !replaced_filenames.contains(&old_fname) {
                                replaced_filenames.push(old_fname.clone());
                            }
                            if !is_par2 {
                                record_replaced_non_par2(
                                    &old_fname,
                                    &mut replaced_non_par2_names,
                                    &mut replaced_non_par2_stems,
                                );
                                record_replaced_non_par2(
                                    &new_fname,
                                    &mut replaced_non_par2_names,
                                    &mut replaced_non_par2_stems,
                                );
                            }
                            if new_fname != old_fname {
                                if by_name.get(&old_fname) == Some(&existing_fidx) {
                                    by_name.remove(&old_fname);
                                }
                                if by_name_lower.get(&old_key) == Some(&existing_fidx) {
                                    by_name_lower.remove(&old_key);
                                }
                                used_lower.remove(&old_key);
                                by_name.insert(new_fname.clone(), existing_fidx);
                                by_name_lower
                                    .insert(normalized_filename_key(&new_fname), existing_fidx);
                                used_lower.insert(normalized_filename_key(&new_fname));
                            }
                            if let Some(ef) = existing_files_by_fidx.get_mut(&existing_fidx) {
                                *ef = job_file_from_nzb(
                                    nzo_id,
                                    existing_fidx,
                                    new_fname,
                                    file,
                                    sum_declared_bytes as u64,
                                );
                            }
                            existing_segs_by_fidx
                                .insert(existing_fidx, pending_segment_infos(file));
                            continue;
                        }
                    }

                    // New file (or Case 1 fresh allocation for deleted / already-verified PAR2 file).
                    let final_name = deduplicate_job_filename(&candidate_name, &mut used_lower);
                    let new_fidx = next_fidx;
                    next_fidx += 1;
                    by_name.insert(final_name.clone(), new_fidx);
                    by_name_lower.insert(normalized_filename_key(&final_name), new_fidx);
                    let new_mkey = archive_member_key(&final_name);
                    if new_mkey.is_structured() {
                        by_member_key.entry(new_mkey).or_insert(new_fidx);
                    }
                    insert_job_file_row(tx, nzo_id, new_fidx, file, &final_name)?;
                    added_segments += upsert_file_segments(
                        &mut upsert_seg_stmt,
                        nzo_id,
                        new_fidx,
                        &file.segments,
                    )?;
                    existing_files_by_fidx.insert(
                        new_fidx,
                        job_file_from_nzb(
                            nzo_id,
                            new_fidx,
                            final_name,
                            file,
                            file.declared_bytes(),
                        ),
                    );
                    existing_segs_by_fidx.insert(new_fidx, pending_segment_infos(file));
                }
            }
        }

        if !replaced_filenames.is_empty() {
            tx.execute(
                "DELETE FROM clean_restart_par2 WHERE nzo_id = ?1",
                params![nzo_id],
            )
            .map_err(db_err)?;
        }

        Self::reconcile_and_reset_retry_segments_in_tx(
            tx,
            nzo_id,
            clear_postproc_checkpoint || added_segments > 0 || !replaced_filenames.is_empty(),
        )?;

        let total: i64 = tx
            .query_row(
                "SELECT COALESCE(SUM(declared_bytes), 0) FROM job_segments WHERE nzo_id = ?1",
                params![nzo_id],
                |r| r.get(0),
            )
            .map_err(db_err)?;

        let downloaded: i64 = tx
            .query_row(
                "SELECT COALESCE(SUM(COALESCE(decoded_len, declared_bytes)), 0)
                 FROM job_segments WHERE nzo_id = ?1 AND state = 'verified'",
                params![nzo_id],
                |r| r.get(0),
            )
            .map_err(db_err)?;

        let refreshed_post_date: Option<i64> = tx
            .query_row(
                "SELECT MIN(post_date) FROM job_files
                 WHERE nzo_id = ?1 AND deleted = 0 AND post_date > 0",
                params![nzo_id],
                |r| r.get(0),
            )
            .map_err(db_err)?;

        reconcile_retry_password_and_nzb_in_tx(
            tx,
            &RetryPasswordReconcileCtx {
                nzo_id,
                pre_meta: &pre_meta,
                new_nzb,
                explicit_password: new_password,
                plan: &eviction_plan,
                any_replaced_or_evicted: !replaced_filenames.is_empty() || added_segments > 0,
                secret_store,
            },
            &mut reclaim_candidates,
        )?;

        tx.execute(
            "UPDATE jobs SET bytes_total = ?2, bytes_downloaded = MIN(?3, ?2),
                             post_date = COALESCE(?4, post_date)
             WHERE nzo_id = ?1 AND published = 0",
            params![nzo_id, total, downloaded, refreshed_post_date],
        )
        .map_err(db_err)?;

        Self::finalize_retry_queue_reset_in_tx(
            tx,
            nzo_id,
            None,
            "Queued",
            secret_store,
            &mut reclaim_candidates,
        )?;

        Ok((added_segments, replaced_filenames, reclaim_candidates))
    }

    /// Reconcile PAR2 recovery flags, reset non-verified segments back to `pending`, and
    /// drop stale post-processing checkpoints when segments changed or `force_clear_checkpoint` is set.
    fn reconcile_and_reset_retry_segments_in_tx(
        tx: &rusqlite::Transaction<'_>,
        nzo_id: &str,
        force_clear_checkpoint: bool,
    ) -> Result<usize> {
        Self::reconcile_par2_recovery_flags_on_conn(tx, Some(nzo_id))?;
        let reset_count = tx
            .execute(
                "UPDATE job_segments SET state = 'pending', attempts = 0
                 WHERE nzo_id = ?1 AND state != 'verified'",
                params![nzo_id],
            )
            .map_err(db_err)?;
        if force_clear_checkpoint || reset_count > 0 {
            tx.execute(
                "DELETE FROM postproc_checkpoints WHERE nzo_id = ?1",
                params![nzo_id],
            )
            .map_err(db_err)?;
        }
        Ok(reset_count)
    }

    /// Apply optional retry password override, transition an unpublished job to `target_status`
    /// while bumping `retry_count`, clear enqueue-only `Paused` priority, and remove stale history.
    fn finalize_retry_queue_reset_in_tx(
        tx: &rusqlite::Transaction<'_>,
        nzo_id: &str,
        new_password: Option<&str>,
        target_status: &str,
        secret_store: Option<&SecretStore>,
        reclaim_candidates: &mut Vec<String>,
    ) -> Result<()> {
        if let Some(pw) = new_password {
            let existing_pw = secret_lifecycle::query_job_opt_col(
                tx,
                "SELECT password FROM jobs WHERE nzo_id = ?1",
                nzo_id,
            )?
            .flatten();
            let protected = secret_lifecycle::protect_password_reusing(
                secret_store,
                existing_pw.as_deref(),
                Some(pw),
                reclaim_candidates,
            )?;
            tx.execute(
                "UPDATE jobs SET password = ?2 WHERE nzo_id = ?1",
                params![nzo_id, protected],
            )
            .map_err(db_err)?;
        }
        tx.execute(
            "UPDATE jobs SET status = ?2, paused = 0, fail_message = '',
                             completed_at = NULL, published = 0, retry_count = retry_count + 1
             WHERE nzo_id = ?1 AND published = 0",
            params![nzo_id, target_status],
        )
        .map_err(db_err)?;
        Self::clear_paused_priority(tx, nzo_id)?;
        if secret_store.is_some() {
            secret_lifecycle::collect_history_secret_refs_on_conn(tx, nzo_id, reclaim_candidates)?;
        }
        tx.execute("DELETE FROM history WHERE nzo_id = ?1", params![nzo_id])
            .map_err(db_err)?;
        Ok(())
    }

    /// Paused is an enqueue-only priority. A resumed job must be schedulable
    /// even if it was saved as Queued with priority -2 by an older version.
    fn clear_paused_priority(tx: &rusqlite::Transaction<'_>, nzo_id: &str) -> Result<()> {
        tx.execute(
            "UPDATE jobs SET priority = ?2 WHERE nzo_id = ?1 AND priority = ?3",
            params![nzo_id, Priority::Normal.as_i32(), Priority::Paused.as_i32()],
        )
        .map_err(db_err)?;
        Ok(())
    }

    /// Merge missing files/segments from a supplemental NZB into an existing retryable job.
    /// Already-verified segments from the same Usenet source are preserved untouched;
    /// incompatible replacements cleanly replace non-deleted non-PAR2 files (incomplete or
    /// already completed) and incomplete PAR2 files in place.
    pub fn merge_retry_nzb(&self, nzo_id: &str, new_nzb: &NzbDocument) -> Result<usize> {
        self.merge_retry_nzb_detailed(nzo_id, new_nzb)
            .map(|(added, _)| added)
    }

    /// Like [`Self::merge_retry_nzb`], also returning the filenames of files whose segments
    /// were incompatibly replaced or evicted so the caller can remove stale on-disk files.
    pub fn merge_retry_nzb_detailed(
        &self,
        nzo_id: &str,
        new_nzb: &NzbDocument,
    ) -> Result<(usize, Vec<String>)> {
        let disk_ctx = self.load_retry_disk_context(nzo_id)?;
        self.with_secret_reclaim(|reclaim| {
            let mut conn = self.conn.lock();
            let tx = conn.transaction().map_err(db_err)?;
            if let Err(reason) =
                Self::check_retry_eligible_in_tx(&tx, nzo_id, &["Failed", "Queued", "Paused"])?
            {
                return Err(NzbError::Database(reason));
            }
            let (added, replaced, candidates) =
                self.merge_retry_nzb_in_tx(&tx, nzo_id, new_nzb, None, false, &disk_ctx)?;
            reclaim.extend(candidates);
            tx.commit().map_err(db_err)?;
            Ok((added, replaced))
        })
    }

    /// Atomically validate that `nzo_id` is still in `Queued` or `Paused` (and unpublished)
    /// inside a single SQLite transaction, merge a supplemental NZB, clear any stale postproc
    /// checkpoint, update optional password, and remove any stale history row.
    pub fn merge_retry_nzb_in_place_tx(
        &self,
        nzo_id: &str,
        new_nzb: &NzbDocument,
        new_password: Option<&str>,
    ) -> Result<std::result::Result<usize, String>> {
        self.merge_retry_nzb_in_place_detailed_tx(nzo_id, new_nzb, new_password)
            .map(|res| res.map(|(added, _)| added))
    }

    /// Like [`Self::merge_retry_nzb_in_place_tx`], also returning replaced filenames for
    /// post-commit on-disk cleanup.
    pub fn merge_retry_nzb_in_place_detailed_tx(
        &self,
        nzo_id: &str,
        new_nzb: &NzbDocument,
        new_password: Option<&str>,
    ) -> Result<std::result::Result<(usize, Vec<String>), String>> {
        let disk_ctx = self.load_retry_disk_context(nzo_id)?;
        self.with_secret_reclaim(|reclaim| {
            let mut conn = self.conn.lock();
            let tx = conn.transaction().map_err(db_err)?;
            if let Err(reason) =
                Self::check_retry_eligible_in_tx(&tx, nzo_id, &["Queued", "Paused"])?
            {
                return Ok(Err(reason));
            }
            let (added, replaced, candidates) =
                self.merge_retry_nzb_in_tx(&tx, nzo_id, new_nzb, new_password, true, &disk_ctx)?;
            reclaim.extend(candidates);
            tx.commit().map_err(db_err)?;
            Ok(Ok((added, replaced)))
        })
    }

    /// Reset only missing/failed segments back to pending for missing-only retry.
    /// Refuses published or non-retryable jobs inside the same SQLite transaction.
    pub fn reset_missing_segments_for_retry(
        &self,
        nzo_id: &str,
        new_password: Option<String>,
    ) -> Result<usize> {
        self.with_secret_reclaim(|reclaim| {
            let mut conn = self.conn.lock();
            let tx = conn.transaction().map_err(db_err)?;
            if let Err(reason) =
                Self::check_retry_eligible_in_tx(&tx, nzo_id, &["Failed", "Queued", "Paused"])?
            {
                return Err(NzbError::Database(reason));
            }
            let reset_count = Self::reconcile_and_reset_retry_segments_in_tx(&tx, nzo_id, false)?;
            Self::finalize_retry_queue_reset_in_tx(
                &tx,
                nzo_id,
                new_password.as_deref(),
                "Queued",
                self.secret_store.as_deref(),
                reclaim,
            )?;
            tx.commit().map_err(db_err)?;
            Ok(reset_count)
        })
    }

    /// Atomically validate inside one SQLite transaction that `nzo_id` is still `Queued` or
    /// `Paused` (and unpublished) before transitioning it for an in-place retry (either directly
    /// to `Verifying` when `resume_in_postproc && status == 'Paused'` or resetting missing
    /// segments back to `Queued`). Prevents concurrent completion/publish from being overwritten.
    pub fn retry_in_place_tx(
        &self,
        nzo_id: &str,
        new_password: Option<String>,
        resume_in_postproc: bool,
    ) -> Result<std::result::Result<(), String>> {
        self.with_secret_reclaim(|reclaim| {
            let mut conn = self.conn.lock();
            let tx = conn.transaction().map_err(db_err)?;
            let current_status =
                match Self::check_retry_eligible_in_tx(&tx, nzo_id, &["Queued", "Paused"])? {
                    Ok(st) => st,
                    Err(reason) => return Ok(Err(reason)),
                };
            let target_status = if resume_in_postproc && current_status == "Paused" {
                "Verifying"
            } else {
                Self::reconcile_and_reset_retry_segments_in_tx(&tx, nzo_id, true)?;
                "Queued"
            };
            Self::finalize_retry_queue_reset_in_tx(
                &tx,
                nzo_id,
                new_password.as_deref(),
                target_status,
                self.secret_store.as_deref(),
                reclaim,
            )?;
            tx.commit().map_err(db_err)?;
            Ok(Ok(()))
        })
    }

    /// Atomically resume a non-terminal job inside one SQLite transaction. Leaves `Completed`,
    /// `Failed`, and `Deleted` rows untouched and returns `Ok(false)` for them or missing rows.
    pub fn resume_job_tx(&self, nzo_id: &str, resume_in_postproc: bool) -> Result<bool> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(db_err)?;

        let status: Option<String> = tx
            .query_row(
                "SELECT status FROM jobs WHERE nzo_id = ?1",
                params![nzo_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?;

        let Some(status) = status else {
            return Ok(false);
        };
        if matches!(status.as_str(), "Completed" | "Failed" | "Deleted") {
            return Ok(false);
        }

        if status == "Paused" {
            let next_status = if resume_in_postproc {
                "Verifying"
            } else {
                "Queued"
            };
            tx.execute(
                "UPDATE jobs SET paused = 0, status = ?2, fail_message = ''
                 WHERE nzo_id = ?1 AND status = 'Paused'",
                params![nzo_id, next_status],
            )
            .map_err(db_err)?;
        } else {
            tx.execute(
                "UPDATE jobs SET paused = 0
                 WHERE nzo_id = ?1 AND status NOT IN ('Completed', 'Failed', 'Deleted')",
                params![nzo_id],
            )
            .map_err(db_err)?;
        }

        Self::clear_paused_priority(&tx, nzo_id)?;
        tx.commit().map_err(db_err)?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_helpers::empty_nzb;
    use super::*;

    fn seed_job(
        store: &StateStore,
        work_root: &Path,
        id: &str,
        priority: Priority,
        status: JobStatus,
        order: i64,
    ) {
        let mut job = JobRecord::test_new(id, work_root.join(id));
        job.priority = priority;
        job.status = status;
        job.paused = status == JobStatus::Paused;
        job.queue_order = order;
        store.insert_job(&job, &empty_nzb()).unwrap();
        // `insert_job` assigns `next_queue_order`; override `queue_order` & `status` explicitly.
        job.queue_order = order;
        store.update_job(&job).unwrap();
        store
            .conn
            .lock()
            .execute(
                "UPDATE jobs SET queue_order = ?2 WHERE nzo_id = ?1",
                params![id, order],
            )
            .unwrap();
    }

    fn movable_ids(store: &StateStore) -> Vec<String> {
        store
            .list_active_jobs()
            .unwrap()
            .into_iter()
            .filter(|j| !j.status.is_postproc())
            .map(|j| j.nzo_id)
            .collect()
    }

    #[test]
    fn switch_and_move_exclude_postproc_and_preserve_priority_tiers() {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::open(dir.path().join("state.db")).unwrap();

        seed_job(
            &store,
            dir.path(),
            "pp-high",
            Priority::High,
            JobStatus::Verifying,
            1,
        );
        seed_job(
            &store,
            dir.path(),
            "h1",
            Priority::High,
            JobStatus::Queued,
            2,
        );
        seed_job(
            &store,
            dir.path(),
            "h2",
            Priority::High,
            JobStatus::Queued,
            3,
        );
        seed_job(
            &store,
            dir.path(),
            "n1",
            Priority::Normal,
            JobStatus::Queued,
            4,
        );
        seed_job(
            &store,
            dir.path(),
            "n2",
            Priority::Normal,
            JobStatus::Paused,
            5,
        );
        seed_job(
            &store,
            dir.path(),
            "n3",
            Priority::Normal,
            JobStatus::Queued,
            6,
        );
        seed_job(
            &store,
            dir.path(),
            "pp-norm",
            Priority::Normal,
            JobStatus::Unpacking,
            7,
        );

        // Moving or targeting a post-processing job is rejected.
        assert_eq!(store.switch_movable_job_tx("pp-high", "0").unwrap(), None);
        assert_eq!(store.switch_movable_job_tx("h1", "pp-norm").unwrap(), None);

        // Switching `h2` to index 0 places it ahead of `h1` without `pp-high` shifting indices.
        assert_eq!(
            store.switch_movable_job_tx("h2", "0").unwrap(),
            Some((0, Priority::High.as_i32()))
        );
        assert_eq!(movable_ids(&store), vec!["h2", "h1", "n1", "n2", "n3"]);

        // Switching `n3` to numeric index 0 clamps it to the top of its Normal priority tier (pos 2)
        // without mutating `n3`'s priority.
        assert_eq!(
            store.switch_movable_job_tx("n3", "0").unwrap(),
            Some((2, Priority::Normal.as_i32()))
        );
        assert_eq!(movable_ids(&store), vec!["h2", "h1", "n3", "n1", "n2"]);
        assert_eq!(
            store.get_job("n3").unwrap().unwrap().priority,
            Priority::Normal
        );

        // Multi-select Up/Down/Top/Bottom preserve relative queue order regardless of call order.
        let rep_up = store
            .move_movable_jobs_tx(&["n2", "n1"], QueueMoveTarget::Up)
            .unwrap()
            .unwrap();
        assert_eq!(
            rep_up,
            QueueMoveReport {
                updated: 2,
                moved: 2,
                total: 2,
                failed_ids: Vec::new(),
            }
        );
        assert_eq!(movable_ids(&store), vec!["h2", "h1", "n1", "n2", "n3"]);

        // Cross-priority Before/After is rejected with a clear error and mutates nothing.
        let cross_err = store
            .move_movable_jobs_tx(&["n1"], QueueMoveTarget::Before("h2"))
            .unwrap()
            .unwrap_err();
        assert!(cross_err.contains("priority"));
        assert_eq!(movable_ids(&store), vec!["h2", "h1", "n1", "n2", "n3"]);

        // Targeting a postproc job in Before/After is rejected.
        let pp_err = store
            .move_movable_jobs_tx(&["n1"], QueueMoveTarget::After("pp-norm"))
            .unwrap()
            .unwrap_err();
        assert!(pp_err.contains("post-processing"));

        // Dropping a contiguous or non-contiguous multi-selection onto any anchor inside
        // the selection itself (Before or After) is a no-op and preserves relative order.
        for (sel, tgt) in [
            (&["n1", "n2"][..], QueueMoveTarget::Before("n1")),
            (&["n1", "n2"][..], QueueMoveTarget::After("n1")),
            (&["n1", "n2"][..], QueueMoveTarget::Before("n2")),
            (&["n1", "n2"][..], QueueMoveTarget::After("n2")),
            (&["n1", "n3"][..], QueueMoveTarget::Before("n1")),
            (&["n1", "n3"][..], QueueMoveTarget::After("n1")),
            (&["n1", "n3"][..], QueueMoveTarget::Before("n3")),
            (&["n1", "n3"][..], QueueMoveTarget::After("n3")),
        ] {
            let rep = store.move_movable_jobs_tx(sel, tgt).unwrap().unwrap();
            assert_eq!(rep.moved, 0);
            assert_eq!(rep.updated, 2);
            assert_eq!(movable_ids(&store), vec!["h2", "h1", "n1", "n2", "n3"]);
        }

        // Non-contiguous multi-selection dropped Before/After an unselected job preserves relative order.
        let rep_after_n2 = store
            .move_movable_jobs_tx(&["n3", "n1"], QueueMoveTarget::After("n2"))
            .unwrap()
            .unwrap();
        assert_eq!(rep_after_n2.moved, 1);
        assert_eq!(movable_ids(&store), vec!["h2", "h1", "n2", "n1", "n3"]);
        let rep_before_n2 = store
            .move_movable_jobs_tx(&["n3", "n2"], QueueMoveTarget::Before("n1"))
            .unwrap()
            .unwrap();
        assert_eq!(rep_before_n2.moved, 1);
        assert_eq!(movable_ids(&store), vec!["h2", "h1", "n2", "n3", "n1"]);
    }
}
