use super::*;

impl StateStore {

    pub fn insert_job(&self, job: &JobRecord, nzb: &NzbDocument) -> Result<()> {
        let mut conn = self.conn.lock();
        let tx = conn
            .transaction()
            .map_err(|e| NzbError::Database(e.to_string()))?;

        let source_json = serde_json::to_string(&job.source).unwrap_or_default();
        let warnings_json = serde_json::to_string(&job.warnings).unwrap_or_else(|_| "[]".into());
        let stage_log_json = serde_json::to_string(&job.stage_log).unwrap_or_else(|_| "[]".into());
        let nzb_xml = nzb.to_xml();

        tx.execute(
            r#"
            INSERT INTO jobs (
                nzo_id, name, source_json, category, priority, pp_level, script, password,
                status, paused, fail_message, recovered_incomplete, recovered_files,
                recovered_segments, warnings_json, content_hash, failure_url, work_dir,
                final_dir, queue_order, created_at, completed_at, bytes_total,
                bytes_downloaded, post_date, retry_count, pre_check_done, duplicate_of,
                published, stage_log_json, nzb_xml
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8,
                ?9, ?10, ?11, ?12, ?13,
                ?14, ?15, ?16, ?17, ?18,
                ?19, ?20, ?21, ?22, ?23,
                ?24, ?25, ?26, ?27, ?28,
                ?29, ?30, ?31
            )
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
        .map_err(|e| NzbError::Database(e.to_string()))?;

        for (fidx, file) in nzb.files.iter().enumerate() {
            let groups_json = serde_json::to_string(&file.groups).unwrap_or_else(|_| "[]".into());
            tx.execute(
                r#"
                INSERT INTO job_files (
                    nzo_id, file_index, file_order, filename, subject, poster, post_date,
                    declared_bytes, groups_json, is_par2, is_par2_recovery
                ) VALUES (?1, ?2, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                "#,
                params![
                    job.nzo_id,
                    fidx as i64,
                    file.filename,
                    file.subject,
                    file.poster,
                    file.date,
                    file.declared_bytes() as i64,
                    groups_json,
                    file.is_par2() as i32,
                    file.is_par2_recovery_volume() as i32,
                ],
            )
            .map_err(|e| NzbError::Database(e.to_string()))?;

            for seg in &file.segments {
                tx.execute(
                    r#"
                    INSERT INTO job_segments (
                        nzo_id, file_index, seg_number, message_id, declared_bytes, state
                    ) VALUES (?1, ?2, ?3, ?4, ?5, 'pending')
                    "#,
                    params![
                        job.nzo_id,
                        fidx as i64,
                        seg.number as i64,
                        seg.message_id,
                        seg.bytes as i64,
                    ],
                )
                .map_err(|e| NzbError::Database(e.to_string()))?;
            }
        }

        tx.commit().map_err(|e| NzbError::Database(e.to_string()))?;
        Ok(())
    }

    /// Insert a lightweight `Fetching` placeholder job row with empty `nzb_xml` and 0 files/segments.
    pub fn insert_placeholder_job(&self, job: &JobRecord) -> Result<()> {
        let conn = self.conn.lock();
        let source_json = serde_json::to_string(&job.source).unwrap_or_default();
        let warnings_json = serde_json::to_string(&job.warnings).unwrap_or_else(|_| "[]".into());
        let stage_log_json = serde_json::to_string(&job.stage_log).unwrap_or_else(|_| "[]".into());

        conn.execute(
            r#"
            INSERT INTO jobs (
                nzo_id, name, source_json, category, priority, pp_level, script, password,
                status, paused, fail_message, recovered_incomplete, recovered_files,
                recovered_segments, warnings_json, content_hash, failure_url, work_dir,
                final_dir, queue_order, created_at, completed_at, bytes_total,
                bytes_downloaded, post_date, retry_count, pre_check_done, duplicate_of,
                published, stage_log_json, nzb_xml
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8,
                ?9, ?10, ?11, ?12, ?13,
                ?14, ?15, ?16, ?17, ?18,
                ?19, ?20, ?21, ?22, ?23,
                ?24, ?25, ?26, ?27, ?28,
                ?29, ?30, ''
            )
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
            ],
        )
        .map_err(|e| NzbError::Database(e.to_string()))?;
        Ok(())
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
        let tx = conn
            .transaction()
            .map_err(|e| NzbError::Database(e.to_string()))?;

        let source_json = serde_json::to_string(&job.source).unwrap_or_default();
        let warnings_json = serde_json::to_string(&job.warnings).unwrap_or_else(|_| "[]".into());
        let stage_log_json = serde_json::to_string(&job.stage_log).unwrap_or_else(|_| "[]".into());

        tx.execute(
            r#"
            INSERT INTO jobs (
                nzo_id, name, source_json, category, priority, pp_level, script, password,
                status, paused, fail_message, recovered_incomplete, recovered_files,
                recovered_segments, warnings_json, content_hash, failure_url, work_dir,
                final_dir, queue_order, created_at, completed_at, bytes_total,
                bytes_downloaded, post_date, retry_count, pre_check_done, duplicate_of,
                published, stage_log_json, nzb_xml
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8,
                ?9, ?10, ?11, ?12, ?13,
                ?14, ?15, ?16, ?17, ?18,
                ?19, ?20, ?21, ?22, ?23,
                ?24, ?25, ?26, ?27, ?28,
                ?29, ?30, ''
            )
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
            ],
        )
        .map_err(|e| NzbError::Database(e.to_string()))?;

        tx.execute(
            "INSERT OR REPLACE INTO pending_fetches (nzo_id, raw_url, opts_json) VALUES (?1, ?2, ?3)",
            params![job.nzo_id, raw_url, opts_json],
        )
        .map_err(|e| NzbError::Database(e.to_string()))?;

        tx.commit().map_err(|e| NzbError::Database(e.to_string()))?;
        Ok(())
    }

    /// List all `Fetching` placeholder jobs along with their persisted [`PendingFetch`], if any.
    pub fn list_fetching_jobs_with_urls(&self) -> Result<Vec<(JobRecord, Option<PendingFetch>)>> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(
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
            )
            .map_err(|e| NzbError::Database(e.to_string()))?;

        let rows = stmt
            .query_map([], |r| {
                let job = row_to_job(r)?;
                let raw_url: Option<String> = r.get(30)?;
                let opts_json: Option<String> = r.get(31)?;
                let fetch = match (raw_url, opts_json) {
                    (Some(u), Some(o)) if !u.is_empty() => Some(PendingFetch {
                        raw_url: u,
                        opts_json: o,
                    }),
                    (Some(u), None) if !u.is_empty() => Some(PendingFetch {
                        raw_url: u,
                        opts_json: "{}".into(),
                    }),
                    _ => None,
                };
                Ok((job, fetch))
            })
            .map_err(|e| NzbError::Database(e.to_string()))?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| NzbError::Database(e.to_string()))?);
        }
        Ok(out)
    }

    /// Atomically replace an existing `Fetching` placeholder job with a parsed NZB under the same `nzo_id`.
    /// Returns `Ok(false)` if the placeholder was deleted or is no longer in `Fetching` state.
    pub fn replace_placeholder_job_with_nzb(
        &self,
        job: &JobRecord,
        nzb: &NzbDocument,
    ) -> Result<bool> {
        let mut conn = self.conn.lock();
        let tx = conn
            .transaction()
            .map_err(|e| NzbError::Database(e.to_string()))?;

        let current_status: Option<String> = tx
            .query_row(
                "SELECT status FROM jobs WHERE nzo_id = ?1",
                params![job.nzo_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| NzbError::Database(e.to_string()))?;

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
                name = ?2,
                source_json = ?3,
                category = ?4,
                priority = ?5,
                pp_level = ?6,
                script = ?7,
                password = ?8,
                status = ?9,
                paused = ?10,
                fail_message = ?11,
                recovered_incomplete = ?12,
                recovered_files = ?13,
                recovered_segments = ?14,
                warnings_json = ?15,
                content_hash = ?16,
                failure_url = ?17,
                work_dir = ?18,
                final_dir = ?19,
                queue_order = ?20,
                created_at = ?21,
                completed_at = ?22,
                bytes_total = ?23,
                bytes_downloaded = ?24,
                post_date = ?25,
                retry_count = ?26,
                pre_check_done = ?27,
                duplicate_of = ?28,
                published = ?29,
                stage_log_json = ?30,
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
        .map_err(|e| NzbError::Database(e.to_string()))?;

        tx.execute(
            "DELETE FROM pending_fetches WHERE nzo_id = ?1",
            params![job.nzo_id],
        )
        .map_err(|e| NzbError::Database(e.to_string()))?;

        tx.execute(
            "DELETE FROM job_segments WHERE nzo_id = ?1",
            params![job.nzo_id],
        )
        .map_err(|e| NzbError::Database(e.to_string()))?;
        tx.execute(
            "DELETE FROM job_files WHERE nzo_id = ?1",
            params![job.nzo_id],
        )
        .map_err(|e| NzbError::Database(e.to_string()))?;

        for (fidx, file) in nzb.files.iter().enumerate() {
            let groups_json = serde_json::to_string(&file.groups).unwrap_or_else(|_| "[]".into());
            tx.execute(
                r#"
                INSERT INTO job_files (
                    nzo_id, file_index, file_order, filename, subject, poster, post_date,
                    declared_bytes, groups_json, is_par2, is_par2_recovery
                ) VALUES (?1, ?2, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                "#,
                params![
                    job.nzo_id,
                    fidx as i64,
                    file.filename,
                    file.subject,
                    file.poster,
                    file.date,
                    file.declared_bytes() as i64,
                    groups_json,
                    file.is_par2() as i32,
                    file.is_par2_recovery_volume() as i32,
                ],
            )
            .map_err(|e| NzbError::Database(e.to_string()))?;

            for seg in &file.segments {
                tx.execute(
                    r#"
                    INSERT INTO job_segments (
                        nzo_id, file_index, seg_number, message_id, declared_bytes, state
                    ) VALUES (?1, ?2, ?3, ?4, ?5, 'pending')
                    "#,
                    params![
                        job.nzo_id,
                        fidx as i64,
                        seg.number as i64,
                        seg.message_id,
                        seg.bytes as i64,
                    ],
                )
                .map_err(|e| NzbError::Database(e.to_string()))?;
            }
        }

        tx.commit().map_err(|e| NzbError::Database(e.to_string()))?;
        Ok(true)
    }

    /// Atomically remove and return a placeholder job only if it still exists in `Fetching` state.
    pub fn take_fetching_placeholder_job(&self, nzo_id: &str) -> Result<Option<JobRecord>> {
        let mut conn = self.conn.lock();
        let tx = conn
            .transaction()
            .map_err(|e| NzbError::Database(e.to_string()))?;

        let existing = tx
            .query_row(
                "SELECT nzo_id, name, source_json, category, priority, pp_level, script, password,
                        status, paused, fail_message, recovered_incomplete, recovered_files,
                        recovered_segments, warnings_json, content_hash, failure_url, work_dir,
                        final_dir, queue_order, created_at, completed_at, bytes_total,
                        bytes_downloaded, post_date, retry_count, pre_check_done, duplicate_of,
                        published, stage_log_json
                 FROM jobs WHERE nzo_id = ?1 AND status = 'Fetching'",
                params![nzo_id],
                row_to_job,
            )
            .optional()
            .map_err(|e| NzbError::Database(e.to_string()))?;

        if existing.is_some() {
            tx.execute(
                "DELETE FROM jobs WHERE nzo_id = ?1 AND status = 'Fetching'",
                params![nzo_id],
            )
            .map_err(|e| NzbError::Database(e.to_string()))?;
        }

        tx.commit().map_err(|e| NzbError::Database(e.to_string()))?;
        Ok(existing)
    }

    pub fn next_queue_order(&self) -> Result<i64> {
        let conn = self.conn.lock();
        let max: Option<i64> = conn
            .query_row("SELECT MAX(queue_order) FROM jobs", [], |r| r.get(0))
            .map_err(|e| NzbError::Database(e.to_string()))?;
        Ok(max.unwrap_or(0) + 1)
    }

    pub fn get_job(&self, nzo_id: &str) -> Result<Option<JobRecord>> {
        let conn = self.conn.lock();
        conn.query_row(
            "SELECT nzo_id, name, source_json, category, priority, pp_level, script, password,
                    status, paused, fail_message, recovered_incomplete, recovered_files,
                    recovered_segments, warnings_json, content_hash, failure_url, work_dir,
                    final_dir, queue_order, created_at, completed_at, bytes_total,
                    bytes_downloaded, post_date, retry_count, pre_check_done, duplicate_of,
                    published, stage_log_json
             FROM jobs WHERE nzo_id = ?1",
            params![nzo_id],
            row_to_job,
        )
        .optional()
        .map_err(|e| NzbError::Database(e.to_string()))
    }

    pub fn list_active_jobs(&self) -> Result<Vec<JobRecord>> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(
                "SELECT nzo_id, name, source_json, category, priority, pp_level, script, password,
                        status, paused, fail_message, recovered_incomplete, recovered_files,
                        recovered_segments, warnings_json, content_hash, failure_url, work_dir,
                        final_dir, queue_order, created_at, completed_at, bytes_total,
                        bytes_downloaded, post_date, retry_count, pre_check_done, duplicate_of,
                        published, stage_log_json
                 FROM jobs
                 WHERE status NOT IN ('Completed', 'Failed', 'Deleted')
                 ORDER BY priority DESC, queue_order ASC",
            )
            .map_err(|e| NzbError::Database(e.to_string()))?;
        let rows = stmt
            .query_map([], row_to_job)
            .map_err(|e| NzbError::Database(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| NzbError::Database(e.to_string()))?);
        }
        Ok(out)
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
        .map_err(|e| NzbError::Database(e.to_string()))?;
        Ok(())
    }

    pub fn delete_job(&self, nzo_id: &str) -> Result<bool> {
        let conn = self.conn.lock();
        let changed = conn
            .execute("DELETE FROM jobs WHERE nzo_id = ?1", params![nzo_id])
            .map_err(|e| NzbError::Database(e.to_string()))?;
        Ok(changed > 0)
    }

    pub fn get_job_files(&self, nzo_id: &str) -> Result<Vec<JobFileRecord>> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(
                "SELECT nzo_id, file_index, filename, subject, poster, post_date, declared_bytes,
                        actual_total_size, declared_crc32, groups_json, is_par2, is_par2_recovery,
                        completed, deleted
                 FROM job_files WHERE nzo_id = ?1 ORDER BY file_order ASC, file_index ASC",
            )
            .map_err(|e| NzbError::Database(e.to_string()))?;
        let rows = stmt
            .query_map(params![nzo_id], |r| {
                let groups_s: String = r.get(9)?;
                let groups: Vec<String> = serde_json::from_str(&groups_s).unwrap_or_default();
                let actual_total: Option<i64> = r.get(7)?;
                let declared_crc: Option<i64> = r.get(8)?;
                Ok(JobFileRecord {
                    nzo_id: r.get(0)?,
                    file_index: r.get::<_, i64>(1)? as usize,
                    filename: r.get(2)?,
                    subject: r.get(3)?,
                    poster: r.get(4)?,
                    post_date: r.get(5)?,
                    declared_bytes: r.get::<_, i64>(6)? as u64,
                    actual_total_size: actual_total.map(|v| v as u64),
                    declared_crc32: declared_crc.map(|v| v as u32),
                    groups,
                    is_par2: r.get::<_, i32>(10)? != 0,
                    is_par2_recovery: r.get::<_, i32>(11)? != 0,
                    completed: r.get::<_, i32>(12)? != 0,
                    deleted: r.get::<_, i32>(13)? != 0,
                })
            })
            .map_err(|e| NzbError::Database(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| NzbError::Database(e.to_string()))?);
        }
        Ok(out)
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
        .map_err(|e| NzbError::Database(e.to_string()))?;
        Ok(())
    }

    pub fn mark_job_file_deleted(&self, nzo_id: &str, file_index: usize) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "UPDATE job_files SET deleted = 1 WHERE nzo_id = ?1 AND file_index = ?2",
            params![nzo_id, file_index as i64],
        )
        .map_err(|e| NzbError::Database(e.to_string()))?;
        Ok(())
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
        let tx = conn
            .transaction()
            .map_err(|e| NzbError::Database(e.to_string()))?;
        for (ord, fidx) in new_order.into_iter().enumerate() {
            tx.execute(
                "UPDATE job_files SET file_order = ?3 WHERE nzo_id = ?1 AND file_index = ?2",
                params![nzo_id, fidx as i64, ord as i64],
            )
            .map_err(|e| NzbError::Database(e.to_string()))?;
        }
        tx.commit().map_err(|e| NzbError::Database(e.to_string()))?;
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
        let tx = conn
            .transaction()
            .map_err(|e| NzbError::Database(e.to_string()))?;
        for (ord, fidx) in order.into_iter().enumerate() {
            tx.execute(
                "UPDATE job_files SET file_order = ?3 WHERE nzo_id = ?1 AND file_index = ?2",
                params![nzo_id, fidx as i64, ord as i64],
            )
            .map_err(|e| NzbError::Database(e.to_string()))?;
        }
        tx.commit().map_err(|e| NzbError::Database(e.to_string()))?;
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
                "avg_age" | "age" | "date" => a.post_date.unwrap_or(0).cmp(&b.post_date.unwrap_or(0)),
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
        let mut conn = self.conn.lock();
        let tx = conn
            .transaction()
            .map_err(|e| NzbError::Database(e.to_string()))?;
        for (idx, job) in jobs.iter().enumerate() {
            tx.execute(
                "UPDATE jobs SET queue_order = ?2 WHERE nzo_id = ?1",
                params![job.nzo_id, (idx + 1) as i64],
            )
            .map_err(|e| NzbError::Database(e.to_string()))?;
        }
        tx.commit().map_err(|e| NzbError::Database(e.to_string()))?;
        Ok(true)
    }

    pub fn get_file_segments(&self, nzo_id: &str, file_index: usize) -> Result<Vec<JobSegmentRecord>> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(
                "SELECT nzo_id, file_index, seg_number, message_id, declared_bytes, state,
                        offset, decoded_len, crc32, attempts
                 FROM job_segments
                 WHERE nzo_id = ?1 AND file_index = ?2
                 ORDER BY seg_number ASC",
            )
            .map_err(|e| NzbError::Database(e.to_string()))?;
        let rows = stmt
            .query_map(params![nzo_id, file_index as i64], |r| {
                let st: String = r.get(5)?;
                let off: Option<i64> = r.get(6)?;
                let dlen: Option<i64> = r.get(7)?;
                let crc: Option<i64> = r.get(8)?;
                Ok(JobSegmentRecord {
                    nzo_id: r.get(0)?,
                    file_index: r.get::<_, i64>(1)? as usize,
                    seg_number: r.get::<_, i64>(2)? as u32,
                    message_id: r.get(3)?,
                    declared_bytes: r.get::<_, i64>(4)? as u64,
                    state: SegmentState::parse(&st),
                    offset: off.map(|v| v as u64),
                    decoded_len: dlen.map(|v| v as u64),
                    crc32: crc.map(|v| v as u32),
                    attempts: r.get::<_, i64>(9)? as u32,
                })
            })
            .map_err(|e| NzbError::Database(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| NzbError::Database(e.to_string()))?);
        }
        Ok(out)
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
        .map_err(|e| NzbError::Database(e.to_string()))?;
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
        let tx = conn
            .transaction()
            .map_err(|e| NzbError::Database(e.to_string()))?;
        if !updates.is_empty() {
            let mut stmt = tx
                .prepare_cached(
                    "UPDATE job_segments
                     SET state = 'verified', offset = ?4, decoded_len = ?5, crc32 = ?6
                     WHERE nzo_id = ?1 AND file_index = ?2 AND seg_number = ?3",
                )
                .map_err(|e| NzbError::Database(e.to_string()))?;
            for &(seg_number, offset, decoded_len, crc32) in updates {
                stmt.execute(params![
                    nzo_id,
                    file_index as i64,
                    seg_number as i64,
                    offset as i64,
                    decoded_len as i64,
                    crc32 as i64,
                ])
                .map_err(|e| NzbError::Database(e.to_string()))?;
            }
        }
        if delta_job_bytes > 0 {
            tx.execute(
                "UPDATE jobs SET bytes_downloaded = MIN(bytes_total, bytes_downloaded + ?2) WHERE nzo_id = ?1",
                params![nzo_id, delta_job_bytes as i64],
            )
            .map_err(|e| NzbError::Database(e.to_string()))?;
        }
        tx.commit().map_err(|e| NzbError::Database(e.to_string()))?;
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
        let tx = conn
            .transaction()
            .map_err(|e| NzbError::Database(e.to_string()))?;
        {
            let mut stmt = tx
                .prepare_cached(
                    "UPDATE job_segments SET state = ?4, attempts = ?5
                     WHERE nzo_id = ?1 AND file_index = ?2 AND seg_number = ?3",
                )
                .map_err(|e| NzbError::Database(e.to_string()))?;
            for &(seg_number, state, attempts) in updates {
                stmt.execute(params![
                    nzo_id,
                    file_index as i64,
                    seg_number as i64,
                    state.as_str(),
                    attempts as i64,
                ])
                .map_err(|e| NzbError::Database(e.to_string()))?;
            }
        }
        tx.commit().map_err(|e| NzbError::Database(e.to_string()))?;
        Ok(())
    }

    pub fn mark_segment_state(
        &self,
        nzo_id: &str,
        file_index: usize,
        seg_number: u32,
        state: SegmentState,
        attempts: u32,
    ) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "UPDATE job_segments SET state = ?4, attempts = ?5
             WHERE nzo_id = ?1 AND file_index = ?2 AND seg_number = ?3",
            params![
                nzo_id,
                file_index as i64,
                seg_number as i64,
                state.as_str(),
                attempts as i64,
            ],
        )
        .map_err(|e| NzbError::Database(e.to_string()))?;
        Ok(())
    }

    /// Merge missing files/segments from a supplemental NZB into an existing job for Retry.
    /// Already-verified segments are preserved untouched!
    pub fn merge_retry_nzb(&self, nzo_id: &str, new_nzb: &NzbDocument) -> Result<usize> {
        let existing_files = self.get_job_files(nzo_id)?;
        let mut by_name: HashMap<String, usize> = existing_files
            .iter()
            .map(|f| (f.filename.clone(), f.file_index))
            .collect();
        let mut next_fidx = existing_files
            .iter()
            .map(|f| f.file_index + 1)
            .max()
            .unwrap_or(0);

        let mut added_segments = 0usize;
        let mut conn = self.conn.lock();
        let tx = conn
            .transaction()
            .map_err(|e| NzbError::Database(e.to_string()))?;

        for file in &new_nzb.files {
            let fidx = if let Some(&idx) = by_name.get(&file.filename) {
                idx
            } else {
                let idx = next_fidx;
                next_fidx += 1;
                by_name.insert(file.filename.clone(), idx);
                let groups_json =
                    serde_json::to_string(&file.groups).unwrap_or_else(|_| "[]".into());
                tx.execute(
                    "INSERT INTO job_files (
                        nzo_id, file_index, filename, subject, poster, post_date,
                        declared_bytes, groups_json, is_par2, is_par2_recovery
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                    params![
                        nzo_id,
                        idx as i64,
                        file.filename,
                        file.subject,
                        file.poster,
                        file.date,
                        file.declared_bytes() as i64,
                        groups_json,
                        file.is_par2() as i32,
                        file.is_par2_recovery_volume() as i32,
                    ],
                )
                .map_err(|e| NzbError::Database(e.to_string()))?;
                idx
            };

            for seg in &file.segments {
                let exists: Option<String> = tx
                    .query_row(
                        "SELECT state FROM job_segments WHERE nzo_id = ?1 AND file_index = ?2 AND seg_number = ?3",
                        params![nzo_id, fidx as i64, seg.number as i64],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|e| NzbError::Database(e.to_string()))?;

                match exists.as_deref() {
                    Some("verified") => {
                        // Reuse already verified segment!
                    }
                    Some(_) => {
                        tx.execute(
                            "UPDATE job_segments SET message_id = ?4, declared_bytes = ?5, state = 'pending', attempts = 0
                             WHERE nzo_id = ?1 AND file_index = ?2 AND seg_number = ?3",
                            params![
                                nzo_id,
                                fidx as i64,
                                seg.number as i64,
                                seg.message_id,
                                seg.bytes as i64,
                            ],
                        )
                        .map_err(|e| NzbError::Database(e.to_string()))?;
                        added_segments += 1;
                    }
                    None => {
                        tx.execute(
                            "INSERT INTO job_segments (
                                nzo_id, file_index, seg_number, message_id, declared_bytes, state
                             ) VALUES (?1, ?2, ?3, ?4, ?5, 'pending')",
                            params![
                                nzo_id,
                                fidx as i64,
                                seg.number as i64,
                                seg.message_id,
                                seg.bytes as i64,
                            ],
                        )
                        .map_err(|e| NzbError::Database(e.to_string()))?;
                        added_segments += 1;
                    }
                }
            }
        }

        // Reconcile historical PAR2 recovery volume flags while preserving verified segments
        Self::reconcile_par2_recovery_flags_on_conn(&tx, Some(nzo_id))?;

        // Also reset any non-verified segments in existing files back to pending so retry fetches only missing
        tx.execute(
            "UPDATE job_segments SET state = 'pending', attempts = 0
             WHERE nzo_id = ?1 AND state != 'verified'",
            params![nzo_id],
        )
        .map_err(|e| NzbError::Database(e.to_string()))?;

        // Recompute bytes_total
        let total: i64 = tx
            .query_row(
                "SELECT COALESCE(SUM(declared_bytes), 0) FROM job_segments WHERE nzo_id = ?1",
                params![nzo_id],
                |r| r.get(0),
            )
            .map_err(|e| NzbError::Database(e.to_string()))?;

        tx.execute(
            "UPDATE jobs SET bytes_total = ?2, status = 'Queued', paused = 0, fail_message = '',
                             completed_at = NULL, retry_count = retry_count + 1
             WHERE nzo_id = ?1",
            params![nzo_id, total],
        )
        .map_err(|e| NzbError::Database(e.to_string()))?;

        tx.commit().map_err(|e| NzbError::Database(e.to_string()))?;
        Ok(added_segments)
    }

    /// Reset only missing/failed segments back to pending for missing-only retry.
    pub fn reset_missing_segments_for_retry(&self, nzo_id: &str, new_password: Option<String>) -> Result<usize> {
        let mut conn = self.conn.lock();
        let tx = conn
            .transaction()
            .map_err(|e| NzbError::Database(e.to_string()))?;

        // Reconcile historical PAR2 recovery volume flags while preserving verified segments
        Self::reconcile_par2_recovery_flags_on_conn(&tx, Some(nzo_id))?;

        let reset_count = tx
            .execute(
                "UPDATE job_segments SET state = 'pending', attempts = 0
                 WHERE nzo_id = ?1 AND state != 'verified'",
                params![nzo_id],
            )
            .map_err(|e| NzbError::Database(e.to_string()))?;

        if let Some(pw) = new_password {
            tx.execute(
                "UPDATE jobs SET password = ?2 WHERE nzo_id = ?1",
                params![nzo_id, pw],
            )
            .map_err(|e| NzbError::Database(e.to_string()))?;
        }

        tx.execute(
            "UPDATE jobs SET status = 'Queued', paused = 0, fail_message = '',
                             completed_at = NULL, retry_count = retry_count + 1
             WHERE nzo_id = ?1",
            params![nzo_id],
        )
        .map_err(|e| NzbError::Database(e.to_string()))?;

        tx.execute("DELETE FROM history WHERE nzo_id = ?1", params![nzo_id])
            .map_err(|e| NzbError::Database(e.to_string()))?;

        tx.commit().map_err(|e| NzbError::Database(e.to_string()))?;
        Ok(reset_count)
    }
}
