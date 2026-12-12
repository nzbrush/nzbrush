use super::sql::{
    canonical_message_id_set, db_err, deduplicate_job_filename, insert_job_file_row,
    insert_job_row, insert_nzb_files_and_segments, is_sorted_subset, normalized_filename_key,
    nzb_file_message_id_set, persist_job_file_order, query_rows, row_to_fetching_job, row_to_job,
    row_to_job_file, row_to_segment, select_non_redundant_nzb_file_indices, JOB_SELECT_COLS,
};
use super::*;
use std::collections::HashSet;

#[derive(Debug, Clone)]
struct ExistingSegmentInfo {
    seg_number: u32,
    message_id: String,
    declared_bytes: u64,
    state: SegmentState,
}

fn normalize_message_id(id: &str) -> &str {
    id.trim().trim_matches(|c| c == '<' || c == '>').trim()
}

fn merge_unique_groups(existing: &[String], incoming: &[String]) -> (Vec<String>, bool) {
    let mut merged = existing.to_vec();
    let mut changed = false;
    for g in incoming.iter().map(|s| s.trim()).filter(|s| !s.is_empty()) {
        if !merged.iter().any(|eg| eg == g) {
            merged.push(g.to_string());
            changed = true;
        }
    }
    (merged, changed)
}

fn upsert_file_segments(
    stmt: &mut rusqlite::CachedStatement<'_>,
    nzo_id: &str,
    fidx: usize,
    segments: &[crate::nzb::NzbSegment],
) -> Result<usize> {
    let mut changed = 0usize;
    for seg in segments {
        changed += stmt
            .execute(params![
                nzo_id,
                fidx as i64,
                seg.number as i64,
                seg.message_id,
                seg.bytes as i64,
            ])
            .map_err(db_err)?;
    }
    Ok(changed)
}

fn pending_segment_infos(file: &crate::nzb::NzbFile) -> Vec<ExistingSegmentInfo> {
    file.segments
        .iter()
        .map(|s| ExistingSegmentInfo {
            seg_number: s.number,
            message_id: s.message_id.clone(),
            declared_bytes: s.bytes,
            state: SegmentState::Pending,
        })
        .collect()
}

fn is_same_source_compatible(
    existing_segs: &[ExistingSegmentInfo],
    file: &crate::nzb::NzbFile,
) -> bool {
    if existing_segs.is_empty() || file.segments.is_empty() {
        return false;
    }
    let existing_by_num: HashMap<u32, &ExistingSegmentInfo> =
        existing_segs.iter().map(|es| (es.seg_number, es)).collect();
    let existing_by_id: HashMap<&str, &ExistingSegmentInfo> = existing_segs
        .iter()
        .filter_map(|es| {
            let norm = normalize_message_id(&es.message_id);
            (!norm.is_empty()).then_some((norm, es))
        })
        .collect();

    let mut new_by_num: HashMap<u32, (&str, u64)> = HashMap::with_capacity(file.segments.len());
    let mut has_overlap = false;
    let mut max_new_seg = 0u32;

    for seg in &file.segments {
        let norm_id = normalize_message_id(&seg.message_id);
        if let Some(&(prev_id, prev_bytes)) = new_by_num.get(&seg.number) {
            if prev_id != norm_id || prev_bytes != seg.bytes {
                return false;
            }
        } else {
            new_by_num.insert(seg.number, (norm_id, seg.bytes));
        }
        max_new_seg = max_new_seg.max(seg.number);

        if let Some(es) = (!norm_id.is_empty())
            .then(|| existing_by_id.get(norm_id))
            .flatten()
        {
            if es.seg_number != seg.number
                || (es.state == SegmentState::Verified && es.declared_bytes != seg.bytes)
            {
                return false;
            }
            has_overlap = true;
        }
        if let Some(es) = existing_by_num.get(&seg.number) {
            if es.state == SegmentState::Verified
                && (norm_id.is_empty()
                    || norm_id != normalize_message_id(&es.message_id)
                    || seg.bytes != es.declared_bytes)
            {
                return false;
            }
        }
    }

    if !has_overlap {
        return false;
    }

    // Reject re-segmented supplements that omit trailing existing segments while changing
    // declared byte sizes of earlier segment numbers (e.g. 3x128 -> 2x192).
    if existing_segs.iter().any(|es| es.seg_number > max_new_seg)
        && new_by_num.iter().any(|(&num, &(_, bytes))| {
            existing_by_num
                .get(&num)
                .is_some_and(|es| es.declared_bytes != bytes)
        })
    {
        return false;
    }
    true
}

fn job_file_from_nzb(
    nzo_id: &str,
    file_index: usize,
    filename: String,
    file: &crate::nzb::NzbFile,
    declared_bytes: u64,
) -> JobFileRecord {
    JobFileRecord {
        nzo_id: nzo_id.to_string(),
        file_index,
        filename,
        subject: file.subject.clone(),
        poster: file.poster.clone(),
        post_date: file.date,
        declared_bytes,
        actual_total_size: None,
        declared_crc32: None,
        groups: file.groups.clone(),
        is_par2: file.is_par2(),
        is_par2_recovery: file.is_par2_recovery_volume(),
        completed: false,
        deleted: false,
    }
}

fn refresh_file_metadata_in_tx(
    tx: &rusqlite::Transaction<'_>,
    nzo_id: &str,
    ef: &mut JobFileRecord,
    file: &crate::nzb::NzbFile,
    sum_and_reset_completed: Option<(i64, bool)>,
) -> Result<()> {
    let new_post_date = if file.date > 0 && (ef.post_date <= 0 || file.date > ef.post_date) {
        file.date
    } else {
        ef.post_date
    };
    let (merged_groups, groups_changed) = merge_unique_groups(&ef.groups, &file.groups);
    if let Some((sum_declared_bytes, reset_completed)) = sum_and_reset_completed {
        let groups_json = serde_json::to_string(&merged_groups).unwrap_or_else(|_| "[]".into());
        tx.execute(
            "UPDATE job_files
             SET post_date = ?3, groups_json = ?4, declared_bytes = ?5,
                 completed = CASE WHEN ?6 != 0 THEN 0 ELSE completed END
             WHERE nzo_id = ?1 AND file_index = ?2",
            params![
                nzo_id,
                ef.file_index as i64,
                new_post_date,
                groups_json,
                sum_declared_bytes,
                reset_completed as i32,
            ],
        )
        .map_err(db_err)?;
        ef.declared_bytes = sum_declared_bytes as u64;
        if reset_completed {
            ef.completed = false;
        }
    } else if new_post_date != ef.post_date || groups_changed {
        let groups_json = serde_json::to_string(&merged_groups).unwrap_or_else(|_| "[]".into());
        tx.execute(
            "UPDATE job_files SET post_date = ?3, groups_json = ?4
             WHERE nzo_id = ?1 AND file_index = ?2",
            params![nzo_id, ef.file_index as i64, new_post_date, groups_json],
        )
        .map_err(db_err)?;
    }
    ef.post_date = new_post_date;
    ef.groups = merged_groups;
    Ok(())
}

impl StateStore {
    pub fn insert_job(&self, job: &JobRecord, nzb: &NzbDocument) -> Result<()> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(db_err)?;
        let nzb_xml = nzb.to_xml();
        insert_job_row(&tx, job, &nzb_xml)?;
        let stats = insert_nzb_files_and_segments(&tx, &job.nzo_id, nzb)?;
        if stats.dropped_duplicate_files > 0 {
            tx.execute(
                "UPDATE jobs SET bytes_total = ?2, bytes_downloaded = MIN(bytes_downloaded, ?2) WHERE nzo_id = ?1",
                params![job.nzo_id, stats.kept_bytes as i64],
            )
            .map_err(db_err)?;
        }
        tx.commit().map_err(db_err)?;
        Ok(())
    }

    /// Insert a lightweight `Fetching` placeholder job row with empty `nzb_xml` and 0 files/segments.
    pub fn insert_placeholder_job(&self, job: &JobRecord) -> Result<()> {
        let conn = self.conn.lock();
        insert_job_row(&conn, job, "")
    }

    /// Insert a `Fetching` placeholder job along with its raw fetch URL and serialized options
    /// in a single transaction so interrupted URL fetches can be resumed across restarts.
    pub fn insert_placeholder_job_with_fetch(
        &self,
        job: &JobRecord,
        raw_url: &str,
        opts_json: &str,
    ) -> Result<()> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(db_err)?;
        insert_job_row(&tx, job, "")?;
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
        let conn = self.conn.lock();
        query_rows(
            &conn,
            "SELECT j.nzo_id, j.name, j.source_json, j.category, j.priority, j.pp_level, j.script, j.password,
                    j.status, j.paused, j.fail_message, j.recovered_incomplete, j.recovered_files,
                    j.recovered_segments, j.warnings_json, j.content_hash, j.failure_url, j.work_dir,
                    j.final_dir, j.queue_order, j.created_at, j.completed_at, j.bytes_total,
                    j.bytes_downloaded, j.post_date, j.retry_count, j.pre_check_done, j.duplicate_of,
                    j.published, j.stage_log_json, pf.raw_url, pf.opts_json
             FROM jobs j
             LEFT JOIN pending_fetches pf ON pf.nzo_id = j.nzo_id
             WHERE j.status = 'Fetching'
             ORDER BY j.queue_order ASC, j.created_at ASC",
            [],
            row_to_fetching_job,
        )
    }

    /// Atomically replace an existing `Fetching` placeholder job with a parsed NZB under the same `nzo_id`.
    /// Returns `Ok(false)` if the placeholder was deleted or is no longer in `Fetching` state.
    pub fn replace_placeholder_job_with_nzb(
        &self,
        job: &JobRecord,
        nzb: &NzbDocument,
    ) -> Result<bool> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(db_err)?;

        let current_status: Option<String> = tx
            .query_row(
                "SELECT status FROM jobs WHERE nzo_id = ?1",
                params![job.nzo_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?;

        if current_status.as_deref() != Some(JobStatus::Fetching.as_str()) {
            return Ok(false);
        }

        let source_json = serde_json::to_string(&job.source).unwrap_or_default();
        let warnings_json = serde_json::to_string(&job.warnings).unwrap_or_else(|_| "[]".into());
        let stage_log_json = serde_json::to_string(&job.stage_log).unwrap_or_else(|_| "[]".into());
        let nzb_xml = nzb.to_xml();

        tx.execute(
            r#"
            UPDATE jobs SET
                name = ?2, source_json = ?3, category = ?4, priority = ?5, pp_level = ?6,
                script = ?7, password = ?8, status = ?9, paused = ?10, fail_message = ?11,
                recovered_incomplete = ?12, recovered_files = ?13, recovered_segments = ?14,
                warnings_json = ?15, content_hash = ?16, failure_url = ?17, work_dir = ?18,
                final_dir = ?19, queue_order = ?20, created_at = ?21, completed_at = ?22,
                bytes_total = ?23, bytes_downloaded = ?24, post_date = ?25, retry_count = ?26,
                pre_check_done = ?27, duplicate_of = ?28, published = ?29, stage_log_json = ?30,
                nzb_xml = ?31
            WHERE nzo_id = ?1 AND status = 'Fetching'
            "#,
            params![
                job.nzo_id,
                job.name,
                source_json,
                job.category,
                job.priority.as_i32(),
                job.pp_level.as_i32(),
                job.script,
                job.password,
                job.status.as_str(),
                job.paused as i32,
                job.fail_message,
                job.recovered_incomplete as i32,
                job.recovered_files as i64,
                job.recovered_segments as i64,
                warnings_json,
                job.content_hash,
                job.failure_url,
                job.work_dir.to_string_lossy().to_string(),
                job.final_dir
                    .as_ref()
                    .map(|p| p.to_string_lossy().to_string()),
                job.queue_order,
                job.created_at,
                job.completed_at,
                job.bytes_total as i64,
                job.bytes_downloaded as i64,
                job.post_date,
                job.retry_count as i64,
                job.pre_check_done as i32,
                job.duplicate_of,
                job.published as i32,
                stage_log_json,
                nzb_xml,
            ],
        )
        .map_err(db_err)?;

        tx.execute(
            "DELETE FROM pending_fetches WHERE nzo_id = ?1",
            params![job.nzo_id],
        )
        .map_err(db_err)?;
        tx.execute(
            "DELETE FROM job_segments WHERE nzo_id = ?1",
            params![job.nzo_id],
        )
        .map_err(db_err)?;
        tx.execute(
            "DELETE FROM job_files WHERE nzo_id = ?1",
            params![job.nzo_id],
        )
        .map_err(db_err)?;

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

    /// Atomically remove and return a placeholder job only if it still exists in `Fetching` state.
    pub fn take_fetching_placeholder_job(&self, nzo_id: &str) -> Result<Option<JobRecord>> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(db_err)?;
        let sql =
            format!("SELECT {JOB_SELECT_COLS} FROM jobs WHERE nzo_id = ?1 AND status = 'Fetching'");
        let existing = tx
            .query_row(&sql, params![nzo_id], row_to_job)
            .optional()
            .map_err(db_err)?;

        if existing.is_some() {
            tx.execute(
                "DELETE FROM jobs WHERE nzo_id = ?1 AND status = 'Fetching'",
                params![nzo_id],
            )
            .map_err(db_err)?;
        }

        tx.commit().map_err(db_err)?;
        Ok(existing)
    }

    /// Like [`Self::take_fetching_placeholder_job`] for a fetch that failed: in the same
    /// transaction the placeholder's replayable request moves to `retry_sources`, so the
    /// History row written next can be retried with the original URL and options.
    pub fn take_failed_fetch_placeholder(&self, nzo_id: &str) -> Result<Option<JobRecord>> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(db_err)?;
        let sql =
            format!("SELECT {JOB_SELECT_COLS} FROM jobs WHERE nzo_id = ?1 AND status = 'Fetching'");
        let existing = tx
            .query_row(&sql, params![nzo_id], row_to_job)
            .optional()
            .map_err(db_err)?;
        if existing.is_some() {
            tx.execute(
                "INSERT OR REPLACE INTO retry_sources (nzo_id, raw_url, opts_json)
                 SELECT nzo_id, raw_url, opts_json FROM pending_fetches WHERE nzo_id = ?1",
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
        Ok(existing)
    }

    /// The replayable request saved for a failed URL attempt, if any.
    pub fn retry_source(&self, nzo_id: &str) -> Result<Option<PendingFetch>> {
        let conn = self.conn.lock();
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
        let conn = self.conn.lock();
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
        // Children reference `jobs(nzo_id)`; check the keys once every table has moved.
        tx.execute_batch("PRAGMA defer_foreign_keys = ON")
            .map_err(db_err)?;
        for table in [
            "jobs",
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
        Ok(true)
    }

    pub fn next_queue_order(&self) -> Result<i64> {
        let conn = self.conn.lock();
        let max: Option<i64> = conn
            .query_row("SELECT MAX(queue_order) FROM jobs", [], |r| r.get(0))
            .map_err(db_err)?;
        Ok(max.unwrap_or(0) + 1)
    }

    pub fn get_job(&self, nzo_id: &str) -> Result<Option<JobRecord>> {
        let conn = self.conn.lock();
        let sql = format!("SELECT {JOB_SELECT_COLS} FROM jobs WHERE nzo_id = ?1");
        conn.query_row(&sql, params![nzo_id], row_to_job)
            .optional()
            .map_err(db_err)
    }

    pub fn list_active_jobs(&self) -> Result<Vec<JobRecord>> {
        let conn = self.conn.lock();
        let sql = format!(
            "SELECT {JOB_SELECT_COLS} FROM jobs
             WHERE status NOT IN ('Completed', 'Failed', 'Deleted')
             ORDER BY priority DESC, queue_order ASC"
        );
        query_rows(&conn, &sql, [], row_to_job)
    }

    /// List all jobs that still own their working directory (all active queue jobs plus
    /// retryable `Failed` jobs). Excludes `Completed` and `Deleted` records.
    pub fn list_work_dir_owner_jobs(&self) -> Result<Vec<JobRecord>> {
        let conn = self.conn.lock();
        let sql = format!(
            "SELECT {JOB_SELECT_COLS} FROM jobs
             WHERE status NOT IN ('Completed', 'Deleted')
             ORDER BY priority DESC, queue_order ASC"
        );
        query_rows(&conn, &sql, [], row_to_job)
    }

    /// Persist worker state without replaying the queue settings captured when the
    /// download started. Users can edit those settings while articles are in flight.
    pub fn update_job_progress(&self, job: &JobRecord) -> Result<()> {
        let warnings = serde_json::to_string(&job.warnings).unwrap_or_else(|_| "[]".into());
        let stages = serde_json::to_string(&job.stage_log).unwrap_or_else(|_| "[]".into());
        self.conn
            .lock()
            .execute(
                "UPDATE jobs SET status = ?2, paused = ?3, fail_message = ?4, warnings_json = ?5,
                final_dir = ?6, completed_at = ?7, bytes_total = ?8, bytes_downloaded = ?9,
                pre_check_done = ?10, published = ?11, stage_log_json = ?12
             WHERE nzo_id = ?1",
                params![
                    job.nzo_id,
                    job.status.as_str(),
                    job.paused,
                    job.fail_message,
                    warnings,
                    job.final_dir
                        .as_ref()
                        .map(|p| p.to_string_lossy().into_owned()),
                    job.completed_at,
                    job.bytes_total as i64,
                    job.bytes_downloaded as i64,
                    job.pre_check_done,
                    job.published,
                    stages,
                ],
            )
            .map_err(db_err)?;
        Ok(())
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
        let changed = self
            .conn
            .lock()
            .execute(
                "UPDATE jobs SET name = COALESCE(?2, name), pp_level = COALESCE(?3, pp_level),
                script = COALESCE(?4, script), password = COALESCE(?5, password)
             WHERE nzo_id = ?1",
                params![
                    nzo_id,
                    name,
                    pp.map(PostProcessLevel::as_i32),
                    script,
                    password
                ],
            )
            .map_err(db_err)?;
        Ok(changed > 0)
    }

    pub fn update_job(&self, job: &JobRecord) -> Result<()> {
        let conn = self.conn.lock();
        let warnings_json = serde_json::to_string(&job.warnings).unwrap_or_else(|_| "[]".into());
        let stage_log_json = serde_json::to_string(&job.stage_log).unwrap_or_else(|_| "[]".into());
        conn.execute(
            r#"
            UPDATE jobs SET
                name = ?2, category = ?3, priority = ?4, pp_level = ?5, script = ?6,
                password = ?7, status = ?8, paused = ?9, fail_message = ?10,
                warnings_json = ?11, final_dir = ?12, queue_order = ?13,
                completed_at = ?14, bytes_total = ?15, bytes_downloaded = ?16,
                retry_count = ?17, pre_check_done = ?18, published = ?19,
                stage_log_json = ?20
            WHERE nzo_id = ?1
            "#,
            params![
                job.nzo_id,
                job.name,
                job.category,
                job.priority.as_i32(),
                job.pp_level.as_i32(),
                job.script,
                job.password,
                job.status.as_str(),
                job.paused as i32,
                job.fail_message,
                warnings_json,
                job.final_dir
                    .as_ref()
                    .map(|p| p.to_string_lossy().to_string()),
                job.queue_order,
                job.completed_at,
                job.bytes_total as i64,
                job.bytes_downloaded as i64,
                job.retry_count as i64,
                job.pre_check_done as i32,
                job.published as i32,
                stage_log_json,
            ],
        )
        .map_err(db_err)?;
        Ok(())
    }

    pub fn delete_job(&self, nzo_id: &str) -> Result<bool> {
        let conn = self.conn.lock();
        let changed = conn
            .execute("DELETE FROM jobs WHERE nzo_id = ?1", params![nzo_id])
            .map_err(db_err)?;
        Ok(changed > 0)
    }

    /// Persist the indexer HTTP header password (`X-DNZB-Password`) for a job so it remains
    /// available as a fallback candidate across restarts and retries.
    pub fn set_job_indexer_password(&self, nzo_id: &str, password: &str) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "UPDATE jobs SET indexer_password = ?2 WHERE nzo_id = ?1",
            params![nzo_id, password],
        )
        .map_err(db_err)?;
        Ok(())
    }

    /// Retrieve the persisted indexer HTTP header password for a job, if any.
    pub fn get_job_indexer_password(&self, nzo_id: &str) -> Result<Option<String>> {
        let conn = self.conn.lock();
        let val: Option<Option<String>> = conn
            .query_row(
                "SELECT indexer_password FROM jobs WHERE nzo_id = ?1",
                params![nzo_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?;
        Ok(val.flatten().filter(|s| !s.is_empty()))
    }

    /// Retrieve the persisted NZB XML for a job, if stored and non-empty.
    pub fn get_job_nzb_xml(&self, nzo_id: &str) -> Result<Option<String>> {
        let conn = self.conn.lock();
        let val: Option<Option<String>> = conn
            .query_row(
                "SELECT nzb_xml FROM jobs WHERE nzo_id = ?1",
                params![nzo_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?;
        Ok(val.flatten().filter(|s| !s.is_empty()))
    }

    pub fn get_job_files(&self, nzo_id: &str) -> Result<Vec<JobFileRecord>> {
        let conn = self.conn.lock();
        query_rows(
            &conn,
            "SELECT nzo_id, file_index, filename, subject, poster, post_date, declared_bytes,
                    actual_total_size, declared_crc32, groups_json, is_par2, is_par2_recovery,
                    completed, deleted
             FROM job_files WHERE nzo_id = ?1 ORDER BY file_order ASC, file_index ASC",
            params![nzo_id],
            row_to_job_file,
        )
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
        let conn = self.conn.lock();
        let rows = query_rows(
            &conn,
            "SELECT file_index, has_unverified_part_crc, declared_file_crc_conflicted
             FROM job_files
             WHERE nzo_id = ?1
               AND (has_unverified_part_crc != 0 OR declared_file_crc_conflicted != 0)",
            params![nzo_id],
            |r| {
                Ok((
                    r.get::<_, i64>(0)? as usize,
                    (r.get::<_, i32>(1)? != 0, r.get::<_, i32>(2)? != 0),
                ))
            },
        )?;
        Ok(rows.into_iter().collect())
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

    pub fn get_file_segments(
        &self,
        nzo_id: &str,
        file_index: usize,
    ) -> Result<Vec<JobSegmentRecord>> {
        let conn = self.conn.lock();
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
            let conn = self.conn.lock();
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

    fn merge_retry_nzb_in_tx(
        tx: &rusqlite::Transaction<'_>,
        nzo_id: &str,
        new_nzb: &NzbDocument,
        new_password: Option<&str>,
        clear_postproc_checkpoint: bool,
    ) -> Result<(usize, Vec<String>)> {
        let existing_files: Vec<JobFileRecord> = query_rows(
            tx,
            "SELECT nzo_id, file_index, filename, subject, poster, post_date, declared_bytes,
                    actual_total_size, declared_crc32, groups_json, is_par2, is_par2_recovery,
                    completed, deleted
             FROM job_files WHERE nzo_id = ?1 ORDER BY file_order ASC, file_index ASC",
            params![nzo_id],
            row_to_job_file,
        )?;
        let mut by_name: HashMap<String, usize> = existing_files
            .iter()
            .map(|f| (f.filename.clone(), f.file_index))
            .collect();
        let mut used_lower: HashSet<String> = existing_files
            .iter()
            .map(|f| normalized_filename_key(&f.filename))
            .collect();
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
        let mut existing_msg_id_sets: Vec<(Vec<String>, usize, String)> =
            Vec::with_capacity(existing_segs_by_fidx.len());
        for f in &existing_files {
            if f.deleted {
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
        let job_has_incomplete_files = existing_files.iter().any(|f| {
            !f.deleted
                && (!f.completed
                    || existing_segs_by_fidx.get(&f.file_index).is_none_or(|s| {
                        s.is_empty() || s.iter().any(|seg| seg.state != SegmentState::Verified)
                    }))
        });
        let mut new_nzb_name_counts: HashMap<String, usize> =
            HashMap::with_capacity(kept_new_indices.len());
        for &idx in &kept_new_indices {
            *new_nzb_name_counts
                .entry(normalized_filename_key(&new_nzb.files[idx].filename))
                .or_insert(0) += 1;
        }
        let mut next_fidx = existing_files
            .iter()
            .map(|f| f.file_index + 1)
            .max()
            .unwrap_or(0);

        let mut added_segments = 0usize;
        let mut replaced_filenames: Vec<String> = Vec::new();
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

            for idx in kept_new_indices {
                let file = &new_nzb.files[idx];
                if let Some(msg_id_set) = nzb_file_message_id_set(file) {
                    if let Some((matched_fidx, existing_filename)) = msg_id_set
                        .first()
                        .and_then(|first_id| existing_by_msg_id.get(first_id.as_str()))
                        .and_then(|candidates| {
                            candidates.iter().find_map(|&entry_idx| {
                                let (existing_sig, existing_fidx, existing_name) =
                                    &existing_msg_id_sets[entry_idx];
                                is_sorted_subset(&msg_id_set, existing_sig)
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

                if let Some(&existing_fidx) = by_name.get(&candidate_name) {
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
                    } else if is_deleted
                        || all_existing_verified
                        || existing_file
                            .as_ref()
                            .is_some_and(|f| f.completed && existing_segs.is_empty())
                    {
                        // Case 1: Skip already-complete verified non-PAR2 file when the job failed
                        // due to incomplete sibling files and the replacement has plausible size.
                        if !is_deleted && all_existing_verified && job_has_incomplete_files {
                            if let Some(ef) = existing_file.as_ref() {
                                let new_decl = file.declared_bytes();
                                let ref_bytes =
                                    ef.declared_bytes.max(ef.actual_total_size.unwrap_or(0));
                                if ef.completed
                                    && !ef.is_par2
                                    && new_nzb_name_counts
                                        .get(&normalized_filename_key(&file.filename))
                                        .copied()
                                        .unwrap_or(0)
                                        == 1
                                    && new_decl > 0
                                    && ref_bytes > 0
                                    && new_decl
                                        .abs_diff(ref_bytes)
                                        .checked_mul(10)
                                        .is_some_and(|d| d <= ref_bytes.max(new_decl))
                                {
                                    continue;
                                }
                            }
                        }
                        // Otherwise fall through to allocate a fresh file_index.
                    } else {
                        // Case 3: Incompatible replacement of an incomplete existing file —
                        // cleanly replace segments and metadata in place and mark stale file
                        // for on-disk deletion.
                        let fidx_i64 = existing_fidx as i64;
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
                             SET subject = ?3, poster = ?4, post_date = ?5, declared_bytes = ?6,
                                 actual_total_size = NULL, declared_crc32 = NULL,
                                 groups_json = ?7, is_par2 = ?8, is_par2_recovery = ?9,
                                 completed = 0, deleted = 0,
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
                            ],
                        )
                        .map_err(db_err)?;

                        if let Some(ef) = existing_files_by_fidx.get_mut(&existing_fidx) {
                            if !replaced_filenames.contains(&ef.filename) {
                                replaced_filenames.push(ef.filename.clone());
                            }
                            let fname = ef.filename.clone();
                            *ef = job_file_from_nzb(
                                nzo_id,
                                existing_fidx,
                                fname,
                                file,
                                sum_declared_bytes as u64,
                            );
                        }
                        existing_segs_by_fidx.insert(existing_fidx, pending_segment_infos(file));
                        continue;
                    }
                }

                // New file (or Case 1 fresh allocation for deleted / already-verified file).
                let final_name = deduplicate_job_filename(&candidate_name, &mut used_lower);
                let new_fidx = next_fidx;
                next_fidx += 1;
                by_name.insert(final_name.clone(), new_fidx);
                insert_job_file_row(tx, nzo_id, new_fidx, file, &final_name)?;
                added_segments +=
                    upsert_file_segments(&mut upsert_seg_stmt, nzo_id, new_fidx, &file.segments)?;
                existing_files_by_fidx.insert(
                    new_fidx,
                    job_file_from_nzb(nzo_id, new_fidx, final_name, file, file.declared_bytes()),
                );
                existing_segs_by_fidx.insert(new_fidx, pending_segment_infos(file));
            }
        }

        if !replaced_filenames.is_empty() {
            tx.execute(
                "DELETE FROM clean_restart_par2 WHERE nzo_id = ?1",
                params![nzo_id],
            )
            .map_err(db_err)?;
        }

        // Reconcile historical PAR2 recovery volume flags while preserving verified segments
        Self::reconcile_par2_recovery_flags_on_conn(tx, Some(nzo_id))?;

        // Also reset any non-verified segments in existing files back to pending so retry fetches only missing
        let reset_segments = tx
            .execute(
                "UPDATE job_segments SET state = 'pending', attempts = 0
                 WHERE nzo_id = ?1 AND state != 'verified'",
                params![nzo_id],
            )
            .map_err(db_err)?;

        if clear_postproc_checkpoint
            || added_segments > 0
            || reset_segments > 0
            || !replaced_filenames.is_empty()
        {
            tx.execute(
                "DELETE FROM postproc_checkpoints WHERE nzo_id = ?1",
                params![nzo_id],
            )
            .map_err(db_err)?;
        }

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

        if let Some(pw) = new_password {
            tx.execute(
                "UPDATE jobs SET password = ?2 WHERE nzo_id = ?1",
                params![nzo_id, pw],
            )
            .map_err(db_err)?;
        } else if let Some(fallback_pw) = new_nzb
            .meta
            .password
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                new_nzb
                    .meta
                    .title
                    .as_deref()
                    .and_then(crate::nzb::extract_braced_password)
            })
        {
            tx.execute(
                "UPDATE jobs SET password = ?2 WHERE nzo_id = ?1 AND (password IS NULL OR password = '')",
                params![nzo_id, fallback_pw],
            )
            .map_err(db_err)?;
        }

        tx.execute(
            "UPDATE jobs SET bytes_total = ?2, bytes_downloaded = MIN(?3, ?2),
                             post_date = COALESCE(?4, post_date),
                             status = 'Queued', paused = 0, fail_message = '',
                             completed_at = NULL, published = 0, retry_count = retry_count + 1
             WHERE nzo_id = ?1 AND published = 0",
            params![nzo_id, total, downloaded, refreshed_post_date],
        )
        .map_err(db_err)?;

        Self::clear_paused_priority(tx, nzo_id)?;
        tx.execute("DELETE FROM history WHERE nzo_id = ?1", params![nzo_id])
            .map_err(db_err)?;

        Ok((added_segments, replaced_filenames))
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
    /// incompatible replacements cleanly replace incomplete files in place.
    pub fn merge_retry_nzb(&self, nzo_id: &str, new_nzb: &NzbDocument) -> Result<usize> {
        self.merge_retry_nzb_detailed(nzo_id, new_nzb)
            .map(|(added, _)| added)
    }

    /// Like [`Self::merge_retry_nzb`], also returning the filenames of incomplete files whose
    /// segments were incompatibly replaced in place so the caller can remove stale partial files.
    pub fn merge_retry_nzb_detailed(
        &self,
        nzo_id: &str,
        new_nzb: &NzbDocument,
    ) -> Result<(usize, Vec<String>)> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(db_err)?;
        if let Err(reason) =
            Self::check_retry_eligible_in_tx(&tx, nzo_id, &["Failed", "Queued", "Paused"])?
        {
            return Err(NzbError::Database(reason));
        }
        let outcome = Self::merge_retry_nzb_in_tx(&tx, nzo_id, new_nzb, None, false)?;
        tx.commit().map_err(db_err)?;
        Ok(outcome)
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
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(db_err)?;
        if let Err(reason) = Self::check_retry_eligible_in_tx(&tx, nzo_id, &["Queued", "Paused"])? {
            return Ok(Err(reason));
        }
        let outcome = Self::merge_retry_nzb_in_tx(&tx, nzo_id, new_nzb, new_password, true)?;
        tx.commit().map_err(db_err)?;
        Ok(Ok(outcome))
    }

    /// Reset only missing/failed segments back to pending for missing-only retry.
    /// Refuses published or non-retryable jobs inside the same SQLite transaction.
    pub fn reset_missing_segments_for_retry(
        &self,
        nzo_id: &str,
        new_password: Option<String>,
    ) -> Result<usize> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(db_err)?;

        if let Err(reason) =
            Self::check_retry_eligible_in_tx(&tx, nzo_id, &["Failed", "Queued", "Paused"])?
        {
            return Err(NzbError::Database(reason));
        }

        Self::reconcile_par2_recovery_flags_on_conn(&tx, Some(nzo_id))?;

        let reset_count = tx
            .execute(
                "UPDATE job_segments SET state = 'pending', attempts = 0
                 WHERE nzo_id = ?1 AND state != 'verified'",
                params![nzo_id],
            )
            .map_err(db_err)?;

        if reset_count > 0 {
            tx.execute(
                "DELETE FROM postproc_checkpoints WHERE nzo_id = ?1",
                params![nzo_id],
            )
            .map_err(db_err)?;
        }

        if let Some(pw) = new_password {
            tx.execute(
                "UPDATE jobs SET password = ?2 WHERE nzo_id = ?1",
                params![nzo_id, pw],
            )
            .map_err(db_err)?;
        }

        tx.execute(
            "UPDATE jobs SET status = 'Queued', paused = 0, fail_message = '',
                             completed_at = NULL, published = 0, retry_count = retry_count + 1
             WHERE nzo_id = ?1 AND published = 0",
            params![nzo_id],
        )
        .map_err(db_err)?;

        Self::clear_paused_priority(&tx, nzo_id)?;
        tx.execute("DELETE FROM history WHERE nzo_id = ?1", params![nzo_id])
            .map_err(db_err)?;

        tx.commit().map_err(db_err)?;
        Ok(reset_count)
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
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(db_err)?;

        let current_status =
            match Self::check_retry_eligible_in_tx(&tx, nzo_id, &["Queued", "Paused"])? {
                Ok(st) => st,
                Err(reason) => return Ok(Err(reason)),
            };

        if resume_in_postproc && current_status == "Paused" {
            if let Some(pw) = new_password {
                tx.execute(
                    "UPDATE jobs SET password = ?2 WHERE nzo_id = ?1",
                    params![nzo_id, pw],
                )
                .map_err(db_err)?;
            }
            tx.execute(
                "UPDATE jobs SET status = 'Verifying', paused = 0, fail_message = '',
                                 completed_at = NULL, retry_count = retry_count + 1
                 WHERE nzo_id = ?1 AND status = 'Paused' AND published = 0",
                params![nzo_id],
            )
            .map_err(db_err)?;
        } else {
            tx.execute(
                "DELETE FROM postproc_checkpoints WHERE nzo_id = ?1",
                params![nzo_id],
            )
            .map_err(db_err)?;
            Self::reconcile_par2_recovery_flags_on_conn(&tx, Some(nzo_id))?;
            tx.execute(
                "UPDATE job_segments SET state = 'pending', attempts = 0
                 WHERE nzo_id = ?1 AND state != 'verified'",
                params![nzo_id],
            )
            .map_err(db_err)?;
            if let Some(pw) = new_password {
                tx.execute(
                    "UPDATE jobs SET password = ?2 WHERE nzo_id = ?1",
                    params![nzo_id, pw],
                )
                .map_err(db_err)?;
            }
            tx.execute(
                "UPDATE jobs SET status = 'Queued', paused = 0, fail_message = '',
                                 completed_at = NULL, published = 0, retry_count = retry_count + 1
                 WHERE nzo_id = ?1 AND status IN ('Queued', 'Paused') AND published = 0",
                params![nzo_id],
            )
            .map_err(db_err)?;
        }

        Self::clear_paused_priority(&tx, nzo_id)?;
        tx.execute("DELETE FROM history WHERE nzo_id = ?1", params![nzo_id])
            .map_err(db_err)?;

        tx.commit().map_err(db_err)?;
        Ok(Ok(()))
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
