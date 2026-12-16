use super::sql::{db_err, update_job_progress_row, EncodedJobProgress, UPSERT_SERVER_STATS_SQL};
use super::*;
use parking_lot::MutexGuard;
use rusqlite::{OpenFlags, Transaction, TransactionBehavior};
use std::sync::atomic::{AtomicUsize, Ordering};

pub(super) fn is_in_memory_db_path(path: &Path) -> bool {
    let s = path.to_string_lossy();
    s.is_empty() || s == ":memory:" || s.contains("mode=memory") || s.starts_with("file::memory:")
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
                ])
                .map_err(db_err)?;
            }
        }

        tx.commit().map_err(db_err)
    }
}
