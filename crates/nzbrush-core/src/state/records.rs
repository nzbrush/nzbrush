use super::*;

impl StateStore {

    pub fn upsert_history(&self, rec: &HistoryRecord) -> Result<()> {
        let conn = self.conn.lock();
        let stage_log_json = serde_json::to_string(&rec.stage_log).unwrap_or_else(|_| "[]".into());
        conn.execute(
            r#"
            INSERT OR REPLACE INTO history (
                nzo_id, name, nzb_name, category, pp, script, status, fail_message,
                bytes, storage, path, completed, download_time, postproc_time,
                archived, stage_log_json, retry_count, password, failure_url, content_hash
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8,
                ?9, ?10, ?11, ?12, ?13, ?14,
                ?15, ?16, ?17, ?18, ?19, ?20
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
                rec.password,
                rec.failure_url,
                rec.content_hash,
            ],
        )
        .map_err(|e| NzbError::Database(e.to_string()))?;
        Ok(())
    }

    pub fn list_history(
        &self,
        archived: bool,
        failed_only: bool,
        category: Option<&str>,
        search: Option<&str>,
    ) -> Result<Vec<HistoryRecord>> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(
                "SELECT nzo_id, name, nzb_name, category, pp, script, status, fail_message,
                        bytes, storage, path, completed, download_time, postproc_time,
                        archived, stage_log_json, retry_count, password, failure_url, content_hash
                 FROM history
                 WHERE archived = ?1
                 ORDER BY completed DESC",
            )
            .map_err(|e| NzbError::Database(e.to_string()))?;
        let rows = stmt
            .query_map(params![archived as i32], |r| {
                let sl_s: String = r.get(15)?;
                let stage_log: Vec<StageLogEntry> = serde_json::from_str(&sl_s).unwrap_or_default();
                Ok(HistoryRecord {
                    nzo_id: r.get(0)?,
                    name: r.get(1)?,
                    nzb_name: r.get(2)?,
                    category: r.get(3)?,
                    pp: r.get(4)?,
                    script: r.get(5)?,
                    status: r.get(6)?,
                    fail_message: r.get(7)?,
                    bytes: r.get::<_, i64>(8)? as u64,
                    storage: r.get(9)?,
                    path: r.get(10)?,
                    completed: r.get(11)?,
                    download_time: r.get::<_, i64>(12)? as u64,
                    postproc_time: r.get::<_, i64>(13)? as u64,
                    archived: r.get::<_, i32>(14)? != 0,
                    stage_log,
                    retry_count: r.get::<_, i64>(16)? as u32,
                    password: r.get(17)?,
                    failure_url: r.get(18)?,
                    content_hash: r.get(19)?,
                })
            })
            .map_err(|e| NzbError::Database(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            let rec = r.map_err(|e| NzbError::Database(e.to_string()))?;
            if failed_only && rec.status != "Failed" {
                continue;
            }
            if let Some(cat) = category {
                if !cat.is_empty() && cat != "*" && !rec.category.eq_ignore_ascii_case(cat) {
                    continue;
                }
            }
            if let Some(q) = search {
                if !q.is_empty() && !rec.name.to_ascii_lowercase().contains(&q.to_ascii_lowercase()) {
                    continue;
                }
            }
            out.push(rec);
        }
        Ok(out)
    }

    pub fn get_history_item(&self, nzo_id: &str) -> Result<Option<HistoryRecord>> {
        let all = self.list_history(false, false, None, None)?;
        if let Some(found) = all.into_iter().find(|h| h.nzo_id == nzo_id) {
            return Ok(Some(found));
        }
        let arch = self.list_history(true, false, None, None)?;
        Ok(arch.into_iter().find(|h| h.nzo_id == nzo_id))
    }

    pub fn archive_history_item(&self, nzo_id: &str, archived: bool) -> Result<bool> {
        let conn = self.conn.lock();
        let n = conn
            .execute(
                "UPDATE history SET archived = ?2 WHERE nzo_id = ?1",
                params![nzo_id, archived as i32],
            )
            .map_err(|e| NzbError::Database(e.to_string()))?;
        Ok(n > 0)
    }

    pub fn delete_history_item(&self, nzo_id: &str) -> Result<bool> {
        let conn = self.conn.lock();
        let n = conn
            .execute("DELETE FROM history WHERE nzo_id = ?1", params![nzo_id])
            .map_err(|e| NzbError::Database(e.to_string()))?;
        Ok(n > 0)
    }

    pub fn purge_history(&self) -> Result<usize> {
        let conn = self.conn.lock();
        let n = conn
            .execute("DELETE FROM history WHERE archived = 0", [])
            .map_err(|e| NzbError::Database(e.to_string()))?;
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
        .map_err(|e| NzbError::Database(e.to_string()))?;
        Ok(())
    }

    pub fn get_script_logs(&self, nzo_id: &str) -> Result<Vec<ScriptLogRecord>> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(
                "SELECT id, nzo_id, script_name, stage, exit_code, output, started_at, finished_at
                 FROM script_logs WHERE nzo_id = ?1 ORDER BY id ASC",
            )
            .map_err(|e| NzbError::Database(e.to_string()))?;
        let rows = stmt
            .query_map(params![nzo_id], |r| {
                Ok(ScriptLogRecord {
                    id: r.get(0)?,
                    nzo_id: r.get(1)?,
                    script_name: r.get(2)?,
                    stage: r.get(3)?,
                    exit_code: r.get(4)?,
                    output: r.get(5)?,
                    started_at: r.get(6)?,
                    finished_at: r.get(7)?,
                })
            })
            .map_err(|e| NzbError::Database(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| NzbError::Database(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn get_last_script_line(&self, nzo_id: &str) -> Result<String> {
        let logs = self.get_script_logs(nzo_id)?;
        for log in logs.iter().rev() {
            if let Some(line) = log
                .output
                .lines()
                .rev()
                .map(str::trim)
                .find(|l| !l.is_empty())
            {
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
        .map_err(|e| NzbError::Database(e.to_string()))?;
        // Keep bounded history of the most recent 200 warnings.
        let _ = conn.execute(
            "DELETE FROM app_warnings WHERE id NOT IN (SELECT id FROM app_warnings ORDER BY id DESC LIMIT 200)",
            [],
        );
        Ok(())
    }

    pub fn list_warnings(&self) -> Result<Vec<WarningEntry>> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare("SELECT kind, text, created_at FROM app_warnings ORDER BY id DESC LIMIT 200")
            .map_err(|e| NzbError::Database(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(WarningEntry {
                    r#type: r.get(0)?,
                    text: r.get(1)?,
                    time: r.get(2)?,
                })
            })
            .map_err(|e| NzbError::Database(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| NzbError::Database(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn clear_warnings(&self) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute("DELETE FROM app_warnings", [])
            .map_err(|e| NzbError::Database(e.to_string()))?;
        Ok(())
    }

    pub fn upsert_server_stats(&self, stats: &ServerStatsRecord) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            r#"
            INSERT OR REPLACE INTO server_stats (
                server_name, bytes_total, bytes_day, bytes_week, bytes_month,
                articles_tried, articles_success, articles_failed, last_error
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
            "#,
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
            ],
        )
        .map_err(|e| NzbError::Database(e.to_string()))?;
        Ok(())
    }

    pub fn list_server_stats(&self) -> Result<Vec<ServerStatsRecord>> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(
                "SELECT server_name, bytes_total, bytes_day, bytes_week, bytes_month,
                        articles_tried, articles_success, articles_failed, last_error
                 FROM server_stats",
            )
            .map_err(|e| NzbError::Database(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(ServerStatsRecord {
                    server_name: r.get(0)?,
                    bytes_total: r.get::<_, i64>(1)? as u64,
                    bytes_day: r.get::<_, i64>(2)? as u64,
                    bytes_week: r.get::<_, i64>(3)? as u64,
                    bytes_month: r.get::<_, i64>(4)? as u64,
                    articles_tried: r.get::<_, i64>(5)? as u64,
                    articles_success: r.get::<_, i64>(6)? as u64,
                    articles_failed: r.get::<_, i64>(7)? as u64,
                    last_error: r.get(8)?,
                })
            })
            .map_err(|e| NzbError::Database(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| NzbError::Database(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn upsert_rss_item(&self, item: &RssItemRecord) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            r#"
            INSERT OR REPLACE INTO rss_items (
                feed_name, guid, title, url, pub_date, size_bytes, category, status, nzo_id
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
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
            ],
        )
        .map_err(|e| NzbError::Database(e.to_string()))?;
        Ok(())
    }

    pub fn list_rss_items(&self, feed_name: &str) -> Result<Vec<RssItemRecord>> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(
                "SELECT feed_name, guid, title, url, pub_date, size_bytes, category, status, nzo_id
                 FROM rss_items WHERE feed_name = ?1 ORDER BY pub_date DESC",
            )
            .map_err(|e| NzbError::Database(e.to_string()))?;
        let rows = stmt
            .query_map(params![feed_name], |r| {
                Ok(RssItemRecord {
                    feed_name: r.get(0)?,
                    guid: r.get(1)?,
                    title: r.get(2)?,
                    url: r.get(3)?,
                    pub_date: r.get(4)?,
                    size_bytes: r.get::<_, i64>(5)? as u64,
                    category: r.get(6)?,
                    status: r.get(7)?,
                    nzo_id: r.get(8)?,
                })
            })
            .map_err(|e| NzbError::Database(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| NzbError::Database(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn clear_rss_items(&self, feed_name: &str) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute("DELETE FROM rss_items WHERE feed_name = ?1", params![feed_name])
            .map_err(|e| NzbError::Database(e.to_string()))?;
        Ok(())
    }

    /// Detect orphaned job directories in `download_dir` not tracked in active jobs.
    pub fn find_orphan_dirs(&self, download_dir: &Path) -> Result<Vec<PathBuf>> {
        if !download_dir.exists() {
            return Ok(Vec::new());
        }
        let active: Vec<JobRecord> = self.list_active_jobs()?;
        let mut active_dirs: std::collections::HashSet<PathBuf> =
            std::collections::HashSet::with_capacity(active.len() * 2);
        for j in active {
            if let Ok(canon) = std::fs::canonicalize(&j.work_dir) {
                active_dirs.insert(canon);
            }
            active_dirs.insert(j.work_dir);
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
            let is_active = active_dirs.contains(&path)
                || std::fs::canonicalize(&path)
                    .map(|c| active_dirs.contains(&c))
                    .unwrap_or(false);
            if !is_active {
                orphans.push(path);
            }
        }
        orphans.sort();
        Ok(orphans)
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
                    if let Some(restored_name) =
                        crate::nzb::sanitize_safe_job_name(&old_job.name)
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
                                    orig_nzb = crate::nzb::sanitize_safe_job_name(&old_hist.nzb_name)
                                        .filter(|f| !crate::nzb::is_internal_saved_nzb_filename(f));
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
                    if let Some(restored_name) =
                        crate::nzb::sanitize_safe_job_name(&old_hist.name)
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
        let _ = self.reconcile_par2_recovery_flags(None)?;
        let mut report = QueueRepairReport::default();
        let active = self.list_active_jobs()?;

        for mut job in active {
            if job.published {
                // Already published before crash/shutdown: finalize as Completed without re-publishing!
                if job.status == JobStatus::RunningScript {
                    job.stage_log.push(StageLogEntry {
                        name: "Script".into(),
                        actions: vec![
                            "Post-processing script interrupted before shutdown; published output preserved"
                                .into(),
                        ],
                    });
                }
                job.status = JobStatus::Completed;
                job.completed_at = Some(Timestamp::now().as_second());
                self.update_job(&job)?;
                report.finalized_published_jobs += 1;
                report.finalized_published_ids.push(job.nzo_id.clone());
                continue;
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
            let nzb_path = orphan.join("__nzbrush_job.nzb");
            if nzb_path.exists() {
                if let Ok(bytes) = std::fs::read(&nzb_path) {
                    if let Ok(parsed) = crate::nzb::parse_nzb(&bytes, true) {
                        let resolved =
                            self.resolve_orphan_metadata(&orphan, &nzb_path, &parsed.document)?;
                        let nzo_id = format!("NZBrush_nzo_{}", uuid::Uuid::new_v4().simple());
                        let order = self.next_queue_order()?;
                        let rec = JobRecord {
                            nzo_id,
                            name: resolved.name,
                            source: JobSource {
                                kind: "orphan_recovery".into(),
                                origin: orphan.to_string_lossy().into_owned(),
                                original_filename: resolved.original_filename,
                            },
                            category: "*".into(),
                            priority: Priority::Normal,
                            pp_level: PostProcessLevel::Delete,
                            script: String::new(),
                            password: parsed.document.meta.password.clone(),
                            status: JobStatus::Paused,
                            paused: true,
                            fail_message: String::new(),
                            recovered_incomplete: parsed.recovered_incomplete,
                            recovered_files: parsed.recovered_files,
                            recovered_segments: parsed.recovered_segments,
                            warnings: parsed.warnings,
                            content_hash: parsed.document.content_hash.clone(),
                            failure_url: None,
                            work_dir: orphan.clone(),
                            final_dir: None,
                            queue_order: order,
                            created_at: Timestamp::now().as_second(),
                            completed_at: None,
                            bytes_total: parsed.document.total_declared_bytes(),
                            bytes_downloaded: 0,
                            post_date: parsed.document.oldest_post_date(),
                            retry_count: 0,
                            pre_check_done: false,
                            duplicate_of: None,
                            published: false,
                            stage_log: Vec::new(),
                        };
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

    /// Create a consistent SQLite backup file atomically with owner-only (`0600`) permissions.
    /// Refuses overwriting the active database or its WAL/SHM sidecar files.
    pub fn backup_to(&self, dest_path: &Path) -> Result<()> {
        if let Some(parent) = dest_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let parent = dest_path.parent().unwrap_or_else(|| Path::new("."));
        let fname = dest_path
            .file_name()
            .ok_or_else(|| NzbError::Storage("Backup destination must include a file name".into()))?;
        let canon_parent = std::fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
        let resolved_dest = canon_parent.join(fname);

        let canon_db = std::fs::canonicalize(&self.db_path).unwrap_or_else(|_| self.db_path.clone());
        let db_name = canon_db
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let wal_path = canon_db.with_file_name(format!("{db_name}-wal"));
        let shm_path = canon_db.with_file_name(format!("{db_name}-shm"));
        if resolved_dest == canon_db || resolved_dest == wal_path || resolved_dest == shm_path {
            return Err(NzbError::Storage(
                "Backup destination cannot overwrite the active state database".into(),
            ));
        }

        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp_name = format!(
            ".{}.tmp.{}.{unique}",
            fname.to_string_lossy(),
            std::process::id()
        );
        let tmp_path = canon_parent.join(tmp_name);
        {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            opts.open(&tmp_path)?;
        }

        let backup_res = (|| -> Result<()> {
            let conn = self.conn.lock();
            let mut dst = Connection::open(&tmp_path)
                .map_err(|e| NzbError::Database(e.to_string()))?;
            let backup = rusqlite::backup::Backup::new(&conn, &mut dst)
                .map_err(|e| NzbError::Database(e.to_string()))?;
            backup
                .run_to_completion(100, std::time::Duration::from_millis(5), None)
                .map_err(|e| NzbError::Database(e.to_string()))?;
            Ok(())
        })();
        if let Err(e) = backup_res {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }
        if let Err(e) = std::fs::rename(&tmp_path, &resolved_dest) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e.into());
        }
        Ok(())
    }

    /// Restore database from a backup file.
    pub fn restore_from(&self, backup_path: &Path) -> Result<()> {
        if !backup_path.exists() {
            return Err(NzbError::Storage(format!(
                "Backup file not found: {}",
                backup_path.display()
            )));
        }
        let mut conn = self.conn.lock();
        // Open backup and copy tables atomically via sqlite backup API
        let src = Connection::open(backup_path).map_err(|e| NzbError::Database(e.to_string()))?;
        {
            let backup = rusqlite::backup::Backup::new(&src, &mut conn)
                .map_err(|e| NzbError::Database(e.to_string()))?;
            backup
                .run_to_completion(100, std::time::Duration::from_millis(5), None)
                .map_err(|e| NzbError::Database(e.to_string()))?;
        }
        Ok(())
    }

    /// Persist clean-shutdown file checkpoints and streaming PAR2 snapshot for a job atomically.
    pub fn save_clean_restart_state(
        &self,
        nzo_id: &str,
        files: &[CleanRestartFileRecord],
        par2_snapshot_json: Option<&str>,
    ) -> Result<()> {
        let mut conn = self.conn.lock();
        let tx = conn
            .transaction()
            .map_err(|e| NzbError::Database(e.to_string()))?;
        tx.execute(
            "DELETE FROM clean_restart_files WHERE nzo_id = ?1",
            params![nzo_id],
        )
        .map_err(|e| NzbError::Database(e.to_string()))?;
        tx.execute(
            "DELETE FROM clean_restart_par2 WHERE nzo_id = ?1",
            params![nzo_id],
        )
        .map_err(|e| NzbError::Database(e.to_string()))?;

        if !files.is_empty() {
            let mut stmt = tx
                .prepare(
                    "INSERT INTO clean_restart_files (
                        nzo_id, file_index, filename, completed, file_len,
                        mtime_sec, mtime_nsec, ctime_sec, ctime_nsec, dev, ino,
                        verified_segment_count, total_size, declared_crc32, ranges_json
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                )
                .map_err(|e| NzbError::Database(e.to_string()))?;
            for rec in files {
                let ranges_json = serde_json::to_string(&rec.ranges)
                    .map_err(|e| NzbError::Database(e.to_string()))?;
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
                ])
                .map_err(|e| NzbError::Database(e.to_string()))?;
            }
        }

        if let Some(snap_json) = par2_snapshot_json {
            tx.execute(
                "INSERT INTO clean_restart_par2 (nzo_id, snapshot_json) VALUES (?1, ?2)",
                params![nzo_id, snap_json],
            )
            .map_err(|e| NzbError::Database(e.to_string()))?;
        }

        tx.commit().map_err(|e| NzbError::Database(e.to_string()))?;
        Ok(())
    }

    /// Atomically load and consume (delete) any persisted clean-shutdown state for `nzo_id`.
    /// When no checkpoint exists, performs read-only queries with zero SQLite writes.
    pub fn take_clean_restart_state(
        &self,
        nzo_id: &str,
    ) -> Result<(
        std::collections::HashMap<usize, CleanRestartFileRecord>,
        Option<String>,
    )> {
        let mut conn = self.conn.lock();
        let mut files = std::collections::HashMap::new();
        {
            let mut stmt = conn
                .prepare(
                    "SELECT file_index, filename, completed, file_len,
                            mtime_sec, mtime_nsec, ctime_sec, ctime_nsec, dev, ino,
                            verified_segment_count, total_size, declared_crc32, ranges_json
                     FROM clean_restart_files WHERE nzo_id = ?1",
                )
                .map_err(|e| NzbError::Database(e.to_string()))?;
            let rows = stmt
                .query_map(params![nzo_id], |r| {
                    let ranges_s: String = r.get(13)?;
                    let ranges: Vec<(u64, u64)> =
                        serde_json::from_str(&ranges_s).unwrap_or_default();
                    Ok(CleanRestartFileRecord {
                        file_index: r.get::<_, i64>(0)? as usize,
                        filename: r.get(1)?,
                        completed: r.get::<_, i32>(2)? != 0,
                        file_len: r.get::<_, i64>(3)? as u64,
                        mtime_sec: r.get(4)?,
                        mtime_nsec: r.get::<_, Option<i64>>(5)?.map(|v| v as u32),
                        ctime_sec: r.get(6)?,
                        ctime_nsec: r.get::<_, Option<i64>>(7)?.map(|v| v as u32),
                        dev: r.get(8)?,
                        ino: r.get(9)?,
                        verified_segment_count: r.get::<_, i64>(10)? as usize,
                        total_size: r.get::<_, Option<i64>>(11)?.map(|v| v as u64),
                        declared_crc32: r.get::<_, Option<i64>>(12)?.map(|v| v as u32),
                        ranges,
                    })
                })
                .map_err(|e| NzbError::Database(e.to_string()))?;
            for row in rows {
                let rec = row.map_err(|e| NzbError::Database(e.to_string()))?;
                files.insert(rec.file_index, rec);
            }
        }
        let snapshot_json: Option<String> = conn
            .query_row(
                "SELECT snapshot_json FROM clean_restart_par2 WHERE nzo_id = ?1",
                params![nzo_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| NzbError::Database(e.to_string()))?;

        if files.is_empty() && snapshot_json.is_none() {
            return Ok((files, None));
        }

        let tx = conn
            .transaction()
            .map_err(|e| NzbError::Database(e.to_string()))?;
        tx.execute(
            "DELETE FROM clean_restart_files WHERE nzo_id = ?1",
            params![nzo_id],
        )
        .map_err(|e| NzbError::Database(e.to_string()))?;
        tx.execute(
            "DELETE FROM clean_restart_par2 WHERE nzo_id = ?1",
            params![nzo_id],
        )
        .map_err(|e| NzbError::Database(e.to_string()))?;
        tx.commit().map_err(|e| NzbError::Database(e.to_string()))?;

        Ok((files, snapshot_json))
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
            .map_err(|e| NzbError::Database(e.to_string()))?;
        if has_any == 0 {
            return Ok(());
        }
        let tx = conn
            .transaction()
            .map_err(|e| NzbError::Database(e.to_string()))?;
        tx.execute(
            "DELETE FROM clean_restart_files WHERE nzo_id = ?1",
            params![nzo_id],
        )
        .map_err(|e| NzbError::Database(e.to_string()))?;
        tx.execute(
            "DELETE FROM clean_restart_par2 WHERE nzo_id = ?1",
            params![nzo_id],
        )
        .map_err(|e| NzbError::Database(e.to_string()))?;
        tx.commit().map_err(|e| NzbError::Database(e.to_string()))?;
        Ok(())
    }

    /// Check for duplicate jobs by title or content_hash in active queue or history.
    pub fn find_duplicate_by_title_or_hash(
        &self,
        title: &str,
        content_hash: &str,
    ) -> Result<Option<String>> {
        let conn = self.conn.lock();
        if let Some(id) = conn
            .query_row(
                "SELECT nzo_id FROM jobs WHERE status != 'Fetching' AND (LOWER(name) = LOWER(?1) OR (content_hash != '' AND content_hash = ?2)) LIMIT 1",
                params![title, content_hash],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| NzbError::Database(e.to_string()))?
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
            .map_err(|e| NzbError::Database(e.to_string()))?
        {
            return Ok(Some(id));
        }
        Ok(None)
    }
}

