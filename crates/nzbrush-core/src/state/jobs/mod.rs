mod candidates;
mod ordering;
mod reshape;
mod retry;
mod rpc;

pub use ordering::{QueueMoveReport, QueueMoveTarget};

use super::sql::{
    db_err, insert_job_row, insert_nzb_files_and_segments, persist_job_file_order,
    query_file_crc_flags, query_rows, replace_fetching_job_row, row_to_fetching_job, row_to_job,
    row_to_job_file, row_to_segment, update_job_progress_row, update_job_row, EncodedJob,
    EncodedJobProgress, JOB_FILE_SELECT_COLS, JOB_SELECT_COLS,
};
use super::*;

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
        self.enqueue_sorted(job, nzb, None, "").map(|_| ())
    }

    /// Recheck the source and active duplicates under the same writer lock as insertion.
    pub fn insert_history_rerun(
        &self,
        source: &str,
        job: &JobRecord,
        nzb: &NzbDocument,
    ) -> Result<bool> {
        self.enqueue_sorted(job, nzb, Some(source), "")
    }

    /// Insert and order eligible jobs before the first scheduler-visible commit.
    pub fn enqueue_sorted(
        &self,
        job: &JobRecord,
        nzb: &NzbDocument,
        source: Option<&str>,
        auto_sort: &str,
    ) -> Result<bool> {
        self.enqueue_sorted_ranked(job, nzb, source, auto_sort, None)
    }

    pub fn enqueue_sorted_ranked(
        &self,
        job: &JobRecord,
        nzb: &NzbDocument,
        source: Option<&str>,
        auto_sort: &str,
        rank: Option<(&str, i32, crate::config::DupeMode)>,
    ) -> Result<bool> {
        let mut created = Vec::new();
        let result = self.prepare_and_insert_job(job, nzb, source, auto_sort, rank, &mut created);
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
        auto_sort: &str,
        rank: Option<(&str, i32, crate::config::DupeMode)>,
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
        let encoded = payload::encode(&nzb_xml)?;
        let enc = EncodedJob::new(job, protected_pw);
        let mut conn = self.conn.lock();
        if let Some(id) = source {
            let allowed: bool = conn.query_row(
                "SELECT EXISTS (SELECT 1 FROM history h JOIN jobs j USING(nzo_id)
                   JOIN job_payloads p USING(nzo_id) WHERE h.nzo_id=?1 AND h.status IN ('Completed','Failed','Deleted')
                   AND j.status IN ('Completed','Failed','Deleted'))",
                params![id], |r| r.get(0)
            ).map_err(db_err)?;
            if !allowed || has_active_content_hash(&conn, &job.content_hash)? {
                return Ok(false);
            }
        }
        let tx = conn.transaction().map_err(db_err)?;
        insert_job_row(&tx, &enc)?;
        candidates::register(&tx, &job.nzo_id, rank)?;
        if let Some(id) = source.filter(|_| job.source.kind == "rpc-redownload") {
            // Publish the new attempt, hide old history and move the external ID
            // in one transaction. Preserve old output and any private working files.
            tx.execute("UPDATE history SET archived=1 WHERE nzo_id=?", [id])
                .map_err(db_err)?;
            tx.execute(
                "UPDATE rpc_job_ids SET nzo_id=?2, shared_output=0 WHERE nzo_id=?1",
                params![id, job.nzo_id],
            )
            .map_err(db_err)?;
            tx.execute(
                "INSERT INTO rpc_pp_params SELECT ?2,name,value FROM rpc_pp_params WHERE nzo_id=?1",
                params![id, job.nzo_id],
            )
            .map_err(db_err)?;
            tx.execute("UPDATE dupe_candidates SET nzo_id=?2,mark='NONE',backup=0,rejected=0 WHERE nzo_id=?1",params![id,job.nzo_id]).map_err(db_err)?;
        }
        sql::store_encoded_payload(&tx, &job.nzo_id, &nzb_xml, encoded)?;
        let stats = insert_nzb_files_and_segments(&tx, job, nzb)?;
        if stats.dropped_duplicate_files > 0 {
            tx.execute(
                "UPDATE jobs SET bytes_total = ?2, bytes_downloaded = MIN(bytes_downloaded, ?2) WHERE nzo_id = ?1",
                params![job.nzo_id, stats.kept_bytes as i64],
            )
            .map_err(db_err)?;
        }
        ordering::auto_sort_in_tx(&tx, auto_sort)?;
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
        self.replace_fetched_placeholder(&mut job.clone(), nzb, None)
    }

    /// Preserve edits since URL ingestion began, including edits during encoding.
    /// Return the committed password in `job` for immediate history recording.
    pub fn replace_fetched_placeholder(
        &self,
        job: &mut JobRecord,
        nzb: &NzbDocument,
        original: Option<&JobRecord>,
    ) -> Result<bool> {
        self.replace_fetched_placeholder_sorted(job, nzb, original, "")
    }

    pub fn replace_fetched_placeholder_sorted(
        &self,
        job: &mut JobRecord,
        nzb: &NzbDocument,
        original: Option<&JobRecord>,
        auto_sort: &str,
    ) -> Result<bool> {
        self.replace_fetched_placeholder_sorted_ranked(job, nzb, original, auto_sort, None)
    }

    pub fn replace_fetched_placeholder_sorted_ranked(
        &self,
        job: &mut JobRecord,
        nzb: &NzbDocument,
        original: Option<&JobRecord>,
        auto_sort: &str,
        rank: Option<(&str, i32, crate::config::DupeMode)>,
    ) -> Result<bool> {
        let id = job.nzo_id.clone();
        let snapshot = |conn: &Connection| {
            conn.query_row(
                "SELECT j.password, p.nzb_xml FROM jobs j LEFT JOIN job_payloads p USING(nzo_id)
                 WHERE j.nzo_id=?1 AND j.status='Fetching'",
                [&id],
                |r| {
                    Ok((
                        r.get::<_, Option<String>>(0)?,
                        r.get::<_, Option<payload::Xml>>(1)?.map(|x| x.0),
                    ))
                },
            )
            .optional()
            .map_err(db_err)
        };
        let Some(previous) = snapshot(&self.read_conn())? else {
            return Ok(false);
        };
        if let Some(original) = original {
            let latest = self.resolve_password_from_db(previous.0.clone());
            if latest != original.password {
                job.password = latest;
            }
        }
        let mut created = Vec::new();
        let result = self.with_secret_reclaim(|reclaim| {
            let protected_pw = secret_lifecycle::protect_password_reusing(
                self.secret_store.as_deref(), previous.0.as_deref(), job.password.as_deref(), reclaim,
            )?;
            if let Some(pw) = &protected_pw {
                if Some(pw) != previous.0.as_ref() && Some(pw) != job.password.as_ref() {
                    created.push(pw.clone());
                }
            }
            let prepare = |pw: Option<&str>, old: Option<&str>, reclaim: &mut Vec<String>, created: &mut Vec<String>| -> Result<_> {
                let hints: Vec<_> = pw.into_iter().collect();
                let protected = secret_lifecycle::protect_nzb_xml_tracking(
                    self.secret_store.as_deref(), old, &hints, &nzb.to_xml(), reclaim, Some(created),
                )?;
                let encoded = payload::encode(&protected)?;
                Ok((protected, encoded))
            };
            let mut payload = prepare(protected_pw.as_deref(), previous.1.as_deref(), reclaim, &mut created)?;
            let mut conn = self.conn.lock();
            let tx = conn.transaction().map_err(db_err)?;
            let Some(current) = snapshot(&tx)? else { return Ok(false) };
            let mut password = protected_pw;
            if current != previous {
                // Only the conflict path re-encodes under the writer. A password edit
                // may already have revoked a reference reused by the first XML.
                drop(payload);
                if current.0 != previous.0 {
                    job.password = self.resolve_password_from_db(current.0.clone());
                    password = current.0;
                }
                reclaim.extend(created.iter().cloned());
                payload = prepare(password.as_deref(), current.1.as_deref(), reclaim, &mut created)?;
            }
            let (nzb_xml, encoded) = payload;
            let enc = EncodedJob::new(job, password);
            if self.secret_store.is_some() {
                secret_lifecycle::collect_pending_fetch_refs_on_conn(&tx, &job.nzo_id, reclaim)?;
            }
            replace_fetching_job_row(&tx, &enc)?;
            candidates::register(&tx, &job.nzo_id, rank)?;
            sql::store_encoded_payload(&tx, &job.nzo_id, &nzb_xml, encoded)?;
            for tbl in ["pending_fetches", "job_segments", "job_files"] {
                tx.execute(&format!("DELETE FROM {tbl} WHERE nzo_id = ?1"), params![job.nzo_id])
                    .map_err(db_err)?;
            }
            let stats = insert_nzb_files_and_segments(&tx, job, nzb)?;
            if stats.dropped_duplicate_files > 0 {
                tx.execute(
                    "UPDATE jobs SET bytes_total = ?2, bytes_downloaded = MIN(bytes_downloaded, ?2) WHERE nzo_id = ?1",
                    params![job.nzo_id, stats.kept_bytes as i64],
                )
                .map_err(db_err)?;
            }
            ordering::auto_sort_in_tx(&tx, auto_sort)?;
            tx.commit().map_err(db_err)?;
            Ok(true)
        });
        if !matches!(result, Ok(true)) {
            self.reclaim_unreferenced_secret_refs(&created);
        }
        result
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
                "rpc_file_ids",
                "rpc_job_ids",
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
                "rpc_file_ids",
                "rpc_job_ids",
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
    /// retryable `Failed` jobs and restorable RPC tombstones).
    pub fn list_work_dir_owner_jobs(&self) -> Result<Vec<JobRecord>> {
        let conn = self.read_conn();
        let sql = format!(
            "SELECT {JOB_SELECT_COLS} FROM jobs
             WHERE status NOT IN ('Completed','Deleted') OR (status='Deleted' AND published=0 AND EXISTS
             (SELECT 1 FROM history h WHERE h.nzo_id=jobs.nzo_id AND h.status='Deleted'))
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

    /// Record the exact publication snapshot before external scripts can move files.
    pub fn update_published_job(
        &self,
        job: &JobRecord,
        files: &[std::path::PathBuf],
        shared_output: bool,
    ) -> Result<()> {
        let enc = EncodedJobProgress::new(job, None);
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(db_err)?;
        update_job_progress_row(&tx, &enc)?;
        // Never expose a shared destination as a client-owned job directory,
        // even after category changes. Commit this with the publication snapshot.
        if shared_output {
            tx.execute(
                "INSERT INTO rpc_job_ids(nzo_id,shared_output) VALUES (?1,1)
             ON CONFLICT(nzo_id) DO UPDATE SET shared_output=1",
                [&job.nzo_id],
            )
            .map_err(db_err)?;
        } else {
            tx.execute(
                "UPDATE rpc_job_ids SET shared_output=0 WHERE nzo_id=?1 AND shared_output=1",
                [&job.nzo_id],
            )
            .map_err(db_err)?;
        }
        tx.execute(
            "DELETE FROM published_outputs WHERE nzo_id=?1",
            [&job.nzo_id],
        )
        .map_err(db_err)?;
        {
            let mut insert = tx
                .prepare("INSERT INTO published_outputs VALUES (?1,?2,?3)")
                .map_err(db_err)?;
            for (pos, file) in files.iter().enumerate() {
                insert
                    .execute(params![job.nzo_id, pos, file.to_string_lossy().as_ref()])
                    .map_err(db_err)?;
            }
        }
        tx.commit().map_err(db_err)
    }

    pub fn published_outputs(&self, id: &str, start: u32) -> Result<Vec<String>> {
        let conn = self.read_conn();
        let mut stmt=conn.prepare("SELECT path FROM published_outputs WHERE nzo_id=?1 AND position>=?2 ORDER BY position LIMIT 101").map_err(db_err)?;
        let rows = stmt
            .query_map(params![id, start], |r| r.get(0))
            .map_err(db_err)?;
        rows.collect::<rusqlite::Result<Vec<_>>>().map_err(db_err)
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
        let val: Option<Option<payload::Xml>> = conn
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
        let raw = val.flatten().map(|xml| xml.0).filter(|s| !s.is_empty());
        Ok(raw
            .map(|xml| self.resolve_nzb_xml_from_db(&xml))
            .filter(|s| !s.is_empty()))
    }

    pub fn rpc_file_ids(&self, key: &str) -> Result<Vec<(i32, usize, bool)>> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(db_err)?;
        tx.execute("INSERT INTO rpc_file_ids(nzo_id,file_index) SELECT nzo_id,file_index FROM job_files f
        WHERE nzo_id=?1 AND deleted=0 AND NOT EXISTS(SELECT 1 FROM rpc_file_ids r WHERE r.nzo_id=f.nzo_id AND r.file_index=f.file_index)", [key]).map_err(db_err)?;
        let out = query_rows(
            &tx,
            "SELECT id,file_index,paused FROM rpc_file_ids WHERE nzo_id=?1",
            [key],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        tx.commit().map_err(db_err)?;
        Ok(out)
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
}
