use super::super::sql::{
    db_err, delete_clean_restart_rows, query_file_crc_flags, query_rows, resolve_safe_backup_dest,
    row_to_clean_restart_file, row_to_watch_file_state, run_sqlite_backup,
};
use super::super::*;

impl StateStore {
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
            super::super::backup_scrub::scrub_backup_database(&mut dst, extra_secrets)?;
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
        super::super::backup_scrub::read_scrubbed_backup_bytes(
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
        let mut staged = super::super::backup_scrub::prepare_staged_restore(
            &self.db_path,
            backup_path,
            |staging| {
                Self::init_schema_on_conn(staging, self.secret_store.as_deref())?;
                Self::reconcile_par2_recovery_flags_on_conn(staging, None)?;
                Ok(())
            },
        )?;
        let mut conn = self.conn.lock();
        let read_guards = self.read_pool.as_ref().map(|p| p.lock_all());
        let preserved = super::super::backup_scrub::capture_live_state_for_restore(&conn)?;
        super::super::backup_scrub::reapply_live_state_after_restore(&mut staged.conn, preserved)?;
        super::super::backup_scrub::verify_sqlite_quick_check(&staged.conn, "Staged backup")?;
        run_sqlite_backup(&staged.conn, &mut conn)?;
        conn.flush_prepared_statement_cache();
        if let Some(ref guards) = read_guards {
            for g in guards {
                g.flush_prepared_statement_cache();
            }
        }
        conn.execute_batch("DROP TRIGGER IF EXISTS temp.reclaim_published_segments")
            .map_err(db_err)?;
        super::super::segment_cleanup::install(&conn)?;
        Ok(())
    }

    /// Perform a read-only restore preview by validating and migrating `backup_path` inside an
    /// isolated staging database, then briefly querying the live database via a read connection.
    /// Never mutates `backup_path`, the live database, or the live `SecretStore`.
    pub fn inspect_restore_from(
        &self,
        backup_path: &Path,
    ) -> Result<super::super::backup_scrub::BackupRestoreInspection> {
        super::super::backup_scrub::inspect_staged_restore(
            &self.db_path,
            backup_path,
            |staging| {
                Self::init_schema_on_conn(staging, None)?;
                Self::reconcile_par2_recovery_flags_on_conn(staging, None)?;
                Ok(())
            },
            || self.read_conn(),
        )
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
