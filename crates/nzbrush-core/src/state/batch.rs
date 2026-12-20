use super::sql::{db_err, update_job_progress_row, EncodedJobProgress, UPSERT_SERVER_STATS_SQL};
use super::*;
use parking_lot::MutexGuard;
use rusqlite::{OpenFlags, Transaction, TransactionBehavior};
use std::sync::atomic::{AtomicUsize, Ordering};

pub(super) fn is_in_memory_db_path(path: &Path) -> bool {
    let s = path.to_string_lossy();
    s.is_empty() || s == ":memory:" || s.contains("mode=memory") || s.starts_with("file::memory:")
}

fn wal_sidecar_path(db_path: &Path) -> PathBuf {
    let mut wal_os = db_path.as_os_str().to_os_string();
    wal_os.push("-wal");
    PathBuf::from(wal_os)
}

/// Snapshot of SQLite database file and page-level storage utilization.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqliteStorageMetrics {
    pub main_bytes: u64,
    pub wal_bytes: u64,
    pub page_size: u64,
    pub page_count: u64,
    pub freelist_count: u64,
}

/// Summary of a manual SQLite WAL checkpoint or `VACUUM` maintenance run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqliteMaintenanceReport {
    pub action: String,
    pub before: SqliteStorageMetrics,
    pub after: SqliteStorageMetrics,
    pub duration_ms: u64,
    pub wal_busy_frames: i64,
    pub wal_log_frames: i64,
    pub wal_checkpointed_frames: i64,
    pub checkpoint_busy: bool,
}

impl SqliteStorageMetrics {
    pub fn allocated_bytes(&self) -> u64 {
        self.page_count.saturating_mul(self.page_size)
    }

    pub fn freelist_bytes(&self) -> u64 {
        self.freelist_count.saturating_mul(self.page_size)
    }

    pub fn live_bytes(&self) -> u64 {
        self.page_count
            .saturating_sub(self.freelist_count)
            .saturating_mul(self.page_size)
    }

    pub fn freelist_ratio(&self) -> f64 {
        if self.page_count == 0 {
            0.0
        } else {
            (self.freelist_count.min(self.page_count) as f64) / (self.page_count as f64)
        }
    }
}

/// Two-connection read-only WAL pool so concurrent WebUI/API polls never wait behind
/// download flush transactions on the writer connection.
pub(super) struct ReadConnPool {
    conns: [Mutex<Connection>; 2],
    next: AtomicUsize,
}

impl ReadConnPool {
    pub(super) fn open(db_path: &Path) -> Result<Self> {
        Ok(Self {
            conns: [
                Mutex::new(Self::open_one(db_path)?),
                Mutex::new(Self::open_one(db_path)?),
            ],
            next: AtomicUsize::new(0),
        })
    }

    fn open_one(db_path: &Path) -> Result<Connection> {
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(db_path, flags).map_err(db_err)?;
        conn.execute_batch(
            "PRAGMA query_only = ON;
             PRAGMA busy_timeout = 5000;
             PRAGMA temp_store = MEMORY;
             PRAGMA cache_size = -8000;",
        )
        .map_err(db_err)?;
        Ok(conn)
    }

    pub(super) fn acquire(&self) -> MutexGuard<'_, Connection> {
        let idx = self.next.fetch_add(1, Ordering::Relaxed) & 1;
        if let Some(guard) = self.conns[idx].try_lock() {
            return guard;
        }
        if let Some(guard) = self.conns[idx ^ 1].try_lock() {
            return guard;
        }
        self.conns[idx].lock()
    }

    pub(super) fn lock_all(&self) -> [MutexGuard<'_, Connection>; 2] {
        [self.conns[0].lock(), self.conns[1].lock()]
    }
}

/// Per-file dirty updates coalesced into a single [`DownloadDbFlushBatch`] transaction.
#[derive(Debug, Clone, Default)]
pub struct FileDbFlushUpdate<'a> {
    pub file_index: usize,
    /// When `true`, updates `actual_total_size` (`COALESCE`), `declared_crc32` (`COALESCE`),
    /// and `completed` on `job_files` (along with monotonic CRC flags).
    pub update_meta: bool,
    pub actual_total_size: Option<u64>,
    pub declared_crc32: Option<u32>,
    pub completed: bool,
    /// Monotonically OR'd into `job_files.has_unverified_part_crc` when `true`.
    pub has_unverified_part_crc: bool,
    /// Monotonically OR'd into `job_files.declared_file_crc_conflicted` when `true`.
    pub declared_file_crc_conflicted: bool,
    /// Verified segment tuples `(seg_number, offset, decoded_len, crc32)`.
    pub verified_segments: &'a [(u32, u64, u64, u32)],
    /// Byte delta added to `jobs.bytes_downloaded` (clamped to `bytes_total`) when
    /// `job_progress` does not already write the full `jobs` progress columns.
    pub delta_job_bytes: u64,
    /// Non-verified segment state transitions `(seg_number, state, attempts)`.
    pub segment_states: &'a [(u32, SegmentState, u32)],
}

impl FileDbFlushUpdate<'_> {
    pub fn is_empty(&self) -> bool {
        !self.update_meta
            && !self.has_unverified_part_crc
            && !self.declared_file_crc_conflicted
            && self.verified_segments.is_empty()
            && self.delta_job_bytes == 0
            && self.segment_states.is_empty()
    }
}

/// Coalesced download-loop database flush payload applied atomically in a single WAL commit.
#[derive(Debug, Clone, Default)]
pub struct DownloadDbFlushBatch<'a> {
    pub nzo_id: &'a str,
    pub files: &'a [FileDbFlushUpdate<'a>],
    pub job_progress: Option<&'a JobRecord>,
    pub server_stats: &'a [ServerStatsRecord],
}

impl DownloadDbFlushBatch<'_> {
    pub fn is_empty(&self) -> bool {
        self.job_progress.is_none()
            && self.server_stats.is_empty()
            && self.files.iter().all(FileDbFlushUpdate::is_empty)
    }
}

impl StateStore {
    /// Open an isolated in-memory `StateStore` (read queries transparently share the primary connection).
    pub fn open_in_memory() -> Result<Self> {
        Self::open(":memory:")
    }

    pub(super) fn read_conn(&self) -> MutexGuard<'_, Connection> {
        match &self.read_pool {
            Some(pool) => pool.acquire(),
            None => self.conn.lock(),
        }
    }

    /// Trigger a non-blocking `PRAGMA wal_checkpoint(PASSIVE);` on the writer connection
    /// (e.g. at job completion boundaries while idle between downloads).
    pub fn passive_wal_checkpoint(&self) -> Result<()> {
        let conn = self.conn.lock();
        conn.query_row("PRAGMA wal_checkpoint(PASSIVE);", [], |_| Ok(()))
            .map_err(db_err)
    }

    /// Run manual SQLite storage maintenance: either a truncating WAL checkpoint (`vacuum = false`)
    /// or a full `VACUUM` compaction followed by prepared-statement cache flush, temp trigger
    /// reinstall, and `PRAGMA wal_checkpoint(TRUNCATE);` (`vacuum = true`).
    pub fn run_sqlite_maintenance(&self, vacuum: bool) -> Result<SqliteMaintenanceReport> {
        let before = self.sqlite_storage_metrics()?;
        let started = std::time::Instant::now();

        let (wal_busy_frames, wal_log_frames, wal_checkpointed_frames) = {
            let conn = self.conn.lock();
            let read_guards = if vacuum {
                self.read_pool.as_ref().map(|p| p.lock_all())
            } else {
                None
            };

            if vacuum {
                conn.execute_batch("VACUUM;").map_err(db_err)?;
                conn.flush_prepared_statement_cache();
                if let Some(ref guards) = read_guards {
                    for g in guards {
                        g.flush_prepared_statement_cache();
                    }
                }
                conn.execute_batch(
                    "DROP TRIGGER IF EXISTS temp.reclaim_published_segments;
                     CREATE TEMP TRIGGER IF NOT EXISTS reclaim_published_segments
                     AFTER UPDATE OF status, published ON main.jobs
                     WHEN NEW.status='Completed' AND NEW.published=1
                     BEGIN
                         DELETE FROM job_segments WHERE nzo_id=NEW.nzo_id;
                     END;",
                )
                .map_err(db_err)?;
            }

            conn.query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })
            .map_err(db_err)?
        };

        let after = self.sqlite_storage_metrics()?;
        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

        Ok(SqliteMaintenanceReport {
            action: if vacuum { "vacuum" } else { "checkpoint" }.to_string(),
            before,
            after,
            duration_ms,
            wal_busy_frames,
            wal_log_frames,
            wal_checkpointed_frames,
            checkpoint_busy: wal_busy_frames != 0,
        })
    }

    /// Open a separate read-only SQLite connection holding an active read transaction so
    /// cross-crate tests can deterministically exercise busy WAL checkpoint reporting.
    #[doc(hidden)]
    pub fn hold_wal_read_snapshot_for_test(&self) -> Result<Box<dyn std::any::Any + Send>> {
        struct WalReadSnapshotHold(Connection);
        impl Drop for WalReadSnapshotHold {
            fn drop(&mut self) {
                let _ = self.0.execute_batch("ROLLBACK;");
            }
        }
        let conn = ReadConnPool::open_one(&self.db_path)?;
        conn.execute_batch("BEGIN; SELECT COUNT(*) FROM jobs;")
            .map_err(db_err)?;
        Ok(Box::new(WalReadSnapshotHold(conn)))
    }

    /// Query SQLite page and file storage utilization via a read-only connection so
    /// `/metrics` scrapes never block behind active download flush transactions.
    pub fn sqlite_storage_metrics(&self) -> Result<SqliteStorageMetrics> {
        let (page_size, page_count, freelist_count) = {
            let conn = self.read_conn();
            let page_size: i64 = conn
                .query_row("PRAGMA page_size", [], |r| r.get(0))
                .map_err(db_err)?;
            let page_count: i64 = conn
                .query_row("PRAGMA page_count", [], |r| r.get(0))
                .map_err(db_err)?;
            let freelist_count: i64 = conn
                .query_row("PRAGMA freelist_count", [], |r| r.get(0))
                .map_err(db_err)?;
            (
                u64::try_from(page_size).unwrap_or(0),
                u64::try_from(page_count).unwrap_or(0),
                u64::try_from(freelist_count).unwrap_or(0),
            )
        };

        let (main_bytes, wal_bytes) = if is_in_memory_db_path(&self.db_path) {
            (page_count.saturating_mul(page_size), 0)
        } else {
            let main_bytes = std::fs::metadata(&self.db_path)
                .map(|m| m.len())
                .unwrap_or(0);
            let wal_bytes = std::fs::metadata(wal_sidecar_path(&self.db_path))
                .map(|m| m.len())
                .unwrap_or(0);
            (main_bytes, wal_bytes)
        };

        Ok(SqliteStorageMetrics {
            main_bytes,
            wal_bytes,
            page_size,
            page_count,
            freelist_count,
        })
    }

    /// Delete multiple jobs and their `job_payloads` rows atomically in a single transaction.
    pub fn delete_jobs_batch<S: AsRef<str>>(&self, nzo_ids: &[S]) -> Result<usize> {
        if nzo_ids.is_empty() {
            return Ok(0);
        }
        let mut reclaim_candidates = Vec::new();
        let deleted = {
            let conn = self.conn.lock();
            let tx = Transaction::new_unchecked(&conn, TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let mut deleted = 0usize;
            {
                let mut del_payload_refs = tx
                    .prepare_cached("DELETE FROM job_payload_secret_refs WHERE nzo_id = ?1")
                    .map_err(db_err)?;
                let mut del_payload = tx
                    .prepare_cached("DELETE FROM job_payloads WHERE nzo_id = ?1")
                    .map_err(db_err)?;
                let mut del_job = tx
                    .prepare_cached("DELETE FROM jobs WHERE nzo_id = ?1")
                    .map_err(db_err)?;
                for id in nzo_ids {
                    let id = id.as_ref();
                    if self.secret_store.is_some() {
                        super::secret_lifecycle::collect_job_secret_refs_on_conn(
                            &tx,
                            id,
                            &mut reclaim_candidates,
                        )?;
                    }
                    del_payload_refs.execute(params![id]).map_err(db_err)?;
                    del_payload.execute(params![id]).map_err(db_err)?;
                    deleted += del_job.execute(params![id]).map_err(db_err)?;
                }
            }
            tx.commit().map_err(db_err)?;
            deleted
        };
        self.reclaim_unreferenced_secret_refs(&reclaim_candidates);
        Ok(deleted)
    }

    /// Coalesce per-file metadata, monotonic CRC flags, verified segment batches, segment state
    /// transitions, optional job progress, and server stat upserts into a single SQLite
    /// `BEGIN IMMEDIATE` transaction.
    ///
    /// Short-circuits without locking `conn` when `batch.is_empty()`, and pre-serializes
    /// `batch.job_progress` JSON fields outside the connection mutex.
    pub fn flush_download_progress_batch(&self, batch: &DownloadDbFlushBatch<'_>) -> Result<()> {
        if batch.is_empty() {
            return Ok(());
        }

        // Pre-encode JSON fields (`warnings_json`, `stage_log_json`, `final_dir`) outside the DB lock.
        let encoded_progress = batch
            .job_progress
            .map(|job| EncodedJobProgress::new(job, None));

        let has_meta = batch.files.iter().any(|f| f.update_meta);
        let has_crc_only = batch.files.iter().any(|f| {
            !f.update_meta && (f.has_unverified_part_crc || f.declared_file_crc_conflicted)
        });
        let has_verified = batch.files.iter().any(|f| !f.verified_segments.is_empty());
        let has_states = batch.files.iter().any(|f| !f.segment_states.is_empty());
        let total_delta_bytes = batch
            .files
            .iter()
            .fold(0u64, |acc, f| acc.saturating_add(f.delta_job_bytes));

        let conn = self.conn.lock();
        let tx =
            Transaction::new_unchecked(&conn, TransactionBehavior::Immediate).map_err(db_err)?;

        if has_meta {
            let mut stmt = tx
                .prepare_cached(
                    "UPDATE job_files
                     SET actual_total_size = COALESCE(?3, actual_total_size),
                         declared_crc32 = COALESCE(?4, declared_crc32),
                         completed = ?5,
                         has_unverified_part_crc = MAX(has_unverified_part_crc, ?6),
                         declared_file_crc_conflicted = MAX(declared_file_crc_conflicted, ?7)
                     WHERE nzo_id = ?1 AND file_index = ?2",
                )
                .map_err(db_err)?;
            for f in batch.files.iter().filter(|f| f.update_meta) {
                stmt.execute(params![
                    batch.nzo_id,
                    f.file_index as i64,
                    f.actual_total_size.map(|v| v as i64),
                    f.declared_crc32.map(|v| v as i64),
                    i32::from(f.completed),
                    i32::from(f.has_unverified_part_crc),
                    i32::from(f.declared_file_crc_conflicted),
                ])
                .map_err(db_err)?;
            }
        }

        if has_crc_only {
            let mut stmt = tx
                .prepare_cached(
                    "UPDATE job_files
                     SET has_unverified_part_crc = MAX(has_unverified_part_crc, ?3),
                         declared_file_crc_conflicted = MAX(declared_file_crc_conflicted, ?4)
                     WHERE nzo_id = ?1 AND file_index = ?2",
                )
                .map_err(db_err)?;
            for f in batch.files.iter().filter(|f| {
                !f.update_meta && (f.has_unverified_part_crc || f.declared_file_crc_conflicted)
            }) {
                stmt.execute(params![
                    batch.nzo_id,
                    f.file_index as i64,
                    i32::from(f.has_unverified_part_crc),
                    i32::from(f.declared_file_crc_conflicted),
                ])
                .map_err(db_err)?;
            }
        }

        if has_verified {
            let mut stmt = tx
                .prepare_cached(
                    "UPDATE job_segments
                     SET state = 'verified', offset = ?4, decoded_len = ?5, crc32 = ?6
                     WHERE nzo_id = ?1 AND file_index = ?2 AND seg_number = ?3",
                )
                .map_err(db_err)?;
            for f in batch
                .files
                .iter()
                .filter(|f| !f.verified_segments.is_empty())
            {
                let fidx = f.file_index as i64;
                for &(seg_number, offset, decoded_len, crc32) in f.verified_segments {
                    stmt.execute(params![
                        batch.nzo_id,
                        fidx,
                        seg_number as i64,
                        offset as i64,
                        decoded_len as i64,
                        crc32 as i64,
                    ])
                    .map_err(db_err)?;
                }
            }
        }

        if has_states {
            let mut stmt = tx
                .prepare_cached(
                    "UPDATE job_segments SET state = ?4, attempts = ?5
                     WHERE nzo_id = ?1 AND file_index = ?2 AND seg_number = ?3",
                )
                .map_err(db_err)?;
            for f in batch.files.iter().filter(|f| !f.segment_states.is_empty()) {
                let fidx = f.file_index as i64;
                for &(seg_number, state, attempts) in f.segment_states {
                    stmt.execute(params![
                        batch.nzo_id,
                        fidx,
                        seg_number as i64,
                        state.as_str(),
                        attempts as i64,
                    ])
                    .map_err(db_err)?;
                }
            }
        }

        let progress_covers_job = encoded_progress
            .as_ref()
            .is_some_and(|enc| enc.nzo_id() == batch.nzo_id);
        if total_delta_bytes > 0 && !progress_covers_job {
            tx.execute(
                "UPDATE jobs SET bytes_downloaded = MIN(bytes_total, bytes_downloaded + ?2)
                 WHERE nzo_id = ?1",
                params![batch.nzo_id, total_delta_bytes as i64],
            )
            .map_err(db_err)?;
        }
        if let Some(ref enc) = encoded_progress {
            update_job_progress_row(&tx, enc)?;
        }

        if !batch.server_stats.is_empty() {
            let mut stmt = tx.prepare_cached(UPSERT_SERVER_STATS_SQL).map_err(db_err)?;
            for stats in batch.server_stats {
                stmt.execute(params![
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
                ])
                .map_err(db_err)?;
            }
        }

        tx.commit().map_err(db_err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nzb::{NzbDocument, NzbFile, NzbSegment};
    use rusqlite::{Transaction, TransactionBehavior};
    use tempfile::tempdir;

    #[test]
    fn sqlite_storage_metrics_helper_math_and_zero_pages() {
        let empty = SqliteStorageMetrics::default();
        assert_eq!(empty.allocated_bytes(), 0);
        assert_eq!(empty.freelist_bytes(), 0);
        assert_eq!(empty.live_bytes(), 0);
        assert_eq!(empty.freelist_ratio(), 0.0);

        let m = SqliteStorageMetrics {
            main_bytes: 40_960,
            wal_bytes: 8_192,
            page_size: 4_096,
            page_count: 10,
            freelist_count: 2,
        };
        assert_eq!(m.allocated_bytes(), 40_960);
        assert_eq!(m.freelist_bytes(), 8_192);
        assert_eq!(m.live_bytes(), 32_768);
        assert!((m.freelist_ratio() - 0.2).abs() < 1e-12);
    }

    #[test]
    fn sqlite_storage_metrics_handles_arbitrary_extensions_wal_and_in_memory() {
        // 1. In-memory DB uses page_count * page_size and wal_bytes == 0.
        let mem = StateStore::open_in_memory().unwrap();
        let mem_metrics = mem.sqlite_storage_metrics().unwrap();
        assert!(mem_metrics.page_size > 0);
        assert!(mem_metrics.page_count > 0);
        assert_eq!(mem_metrics.main_bytes, mem_metrics.allocated_bytes());
        assert_eq!(mem_metrics.wal_bytes, 0);
        assert!(mem_metrics.live_bytes() > 0);
        assert!((0.0..=1.0).contains(&mem_metrics.freelist_ratio()));

        // 2. On-disk DB with `.sqlite` extension detects `<path>-wal` accurately and does not
        //    stall while the writer connection holds an uncommitted IMMEDIATE transaction.
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("nzbrush_state.sqlite");
        let store = StateStore::open(&db_path).unwrap();

        let doc = NzbDocument {
            files: vec![NzbFile {
                poster: "poster@example.invalid".into(),
                date: 1_700_000_000,
                subject: "test.bin".into(),
                filename: "test.bin".into(),
                groups: vec!["alt.binaries.test".into()],
                segments: (1..=40)
                    .map(|n| NzbSegment {
                        bytes: 1024,
                        number: n,
                        message_id: format!("seg-{n}-padding-0123456789@example.invalid"),
                    })
                    .collect(),
            }],
            meta: Default::default(),
            content_hash: "hash_metrics_wal".into(),
        };
        let job = JobRecord {
            nzo_id: "nzo_metrics_1".into(),
            name: "metrics_job".into(),
            source: JobSource {
                kind: "upload".into(),
                origin: "metrics.nzb".into(),
                original_filename: Some("metrics.nzb".into()),
            },
            category: "*".into(),
            priority: Priority::Normal,
            pp_level: PostProcessLevel::Download,
            script: String::new(),
            password: None,
            status: JobStatus::Queued,
            paused: false,
            fail_message: String::new(),
            recovered_incomplete: false,
            recovered_files: 0,
            recovered_segments: 0,
            warnings: Vec::new(),
            content_hash: "hash_metrics_wal".into(),
            failure_url: None,
            work_dir: dir.path().join("work"),
            final_dir: None,
            queue_order: 1,
            created_at: 1_700_000_000,
            completed_at: None,
            bytes_total: 40_960,
            bytes_downloaded: 0,
            post_date: Some(1_700_000_000),
            retry_count: 0,
            pre_check_done: false,
            duplicate_of: None,
            published: false,
            stage_log: Vec::new(),
        };
        store.insert_job(&job, &doc).unwrap();

        // Hold an active IMMEDIATE transaction on the writer connection while scraping metrics.
        let writer_conn = store.conn.lock();
        let tx = Transaction::new_unchecked(&writer_conn, TransactionBehavior::Immediate).unwrap();
        tx.execute(
            "INSERT OR REPLACE INTO state_meta (key, value) VALUES ('wal_probe', 42)",
            [],
        )
        .unwrap();

        let disk_metrics = store.sqlite_storage_metrics().unwrap();
        assert!(disk_metrics.main_bytes > 0);
        assert!(
            disk_metrics.wal_bytes > 0,
            "expected non-zero wal_bytes for `.sqlite-wal` sidecar, got {disk_metrics:?}"
        );
        assert!(disk_metrics.live_bytes() > 0);
        assert!((0.0..=1.0).contains(&disk_metrics.freelist_ratio()));
        assert_eq!(
            wal_sidecar_path(&db_path),
            dir.path().join("nzbrush_state.sqlite-wal")
        );
        assert_eq!(
            wal_sidecar_path(Path::new("state.db")),
            PathBuf::from("state.db-wal")
        );
        drop(tx);
        drop(writer_conn);
    }

    #[test]
    fn server_stats_articles_missing_migrates_legacy_db_and_persists() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("legacy_stats.db");
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE server_stats (
                    server_name TEXT PRIMARY KEY,
                    bytes_total INTEGER NOT NULL DEFAULT 0,
                    bytes_day INTEGER NOT NULL DEFAULT 0,
                    bytes_week INTEGER NOT NULL DEFAULT 0,
                    bytes_month INTEGER NOT NULL DEFAULT 0,
                    articles_tried INTEGER NOT NULL DEFAULT 0,
                    articles_success INTEGER NOT NULL DEFAULT 0,
                    articles_failed INTEGER NOT NULL DEFAULT 0,
                    last_error TEXT,
                    quota_baseline_bytes INTEGER NOT NULL DEFAULT 0
                );
                INSERT INTO server_stats (
                    server_name, bytes_total, articles_tried, articles_success, articles_failed
                ) VALUES ('legacy-srv', 4096, 10, 8, 2);",
            )
            .unwrap();
        }

        let store = StateStore::open(&db_path).unwrap();
        let loaded = store.list_server_stats().unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].server_name, "legacy-srv");
        assert_eq!(loaded[0].articles_failed, 2);
        assert_eq!(loaded[0].articles_missing, 0);
        assert_eq!(loaded[0].articles_unclassified, 2);
        assert_eq!(
            loaded[0]
                .articles_failed
                .saturating_sub(loaded[0].articles_missing)
                .saturating_sub(loaded[0].articles_unclassified),
            0
        );

        // Add one real post-upgrade non-430 failure and reopen the migrated DB:
        // articles_unclassified must remain 2 so the new failure counts as other_errors = 1.
        store
            .upsert_server_stats(&ServerStatsRecord {
                volumes: {
                    let mut v = crate::state::volumes::Volumes::new(
                        jiff::Timestamp::from_second(123).unwrap(),
                        &jiff::tz::TimeZone::UTC,
                    );
                    v.record(123, 123, 4096, 8, 3);
                    v
                },
                server_name: "legacy-srv".into(),
                bytes_total: 4096,
                articles_tried: 11,
                articles_success: 8,
                articles_failed: 3,
                articles_missing: 0,
                articles_unclassified: 2,
                ..Default::default()
            })
            .unwrap();
        drop(store);

        let reopened = StateStore::open(&db_path).unwrap();
        let after_reopen = reopened.list_server_stats().unwrap();
        assert_eq!(after_reopen.len(), 1);
        assert_eq!(
            after_reopen[0].volumes.series(123, 123).days,
            [[4096, 8, 3]]
        );
        assert_eq!(after_reopen[0].articles_failed, 3);
        assert_eq!(after_reopen[0].articles_missing, 0);
        assert_eq!(after_reopen[0].articles_unclassified, 2);
        assert_eq!(
            after_reopen[0]
                .articles_failed
                .saturating_sub(after_reopen[0].articles_missing)
                .saturating_sub(after_reopen[0].articles_unclassified),
            1
        );

        reopened
            .upsert_server_stats(&ServerStatsRecord {
                server_name: "legacy-srv".into(),
                bytes_total: 8192,
                articles_tried: 20,
                articles_success: 14,
                articles_failed: 6,
                articles_missing: 3,
                articles_unclassified: 2,
                ..Default::default()
            })
            .unwrap();
        let updated = reopened.list_server_stats().unwrap();
        assert_eq!(updated.len(), 1);
        assert_eq!(updated[0].articles_failed, 6);
        assert_eq!(updated[0].articles_missing, 3);
        assert_eq!(updated[0].articles_unclassified, 2);
        assert_eq!(
            updated[0]
                .articles_failed
                .saturating_sub(updated[0].articles_missing)
                .saturating_sub(updated[0].articles_unclassified),
            1
        );
    }
}
