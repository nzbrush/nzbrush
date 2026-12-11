mod jobs;
mod records;
mod sql;

pub(crate) use sql::split_dedup_stem_and_suffix;
use sql::{collect_par2_flag_updates, db_err};
pub use sql::{
    deduplicate_job_filename, nzb_deduplicated_declared_bytes, strip_dedup_filename_suffix,
};

use crate::config::{PostProcessLevel, Priority};
use crate::error::{NzbError, Result};
use crate::nzb::NzbDocument;
use crate::storage::VerifiedSegmentRecord;
use jiff::Timestamp;
use parking_lot::Mutex;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Job lifecycle status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum JobStatus {
    Fetching,
    Queued,
    Paused,
    Downloading,
    Verifying,
    Repairing,
    Unpacking,
    RunningScript,
    Moving,
    Completed,
    Failed,
    Deleted,
}

impl JobStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fetching => "Fetching",
            Self::Queued => "Queued",
            Self::Paused => "Paused",
            Self::Downloading => "Downloading",
            Self::Verifying => "Verifying",
            Self::Repairing => "Repairing",
            Self::Unpacking => "Unpacking",
            Self::RunningScript => "RunningScript",
            Self::Moving => "Moving",
            Self::Completed => "Completed",
            Self::Failed => "Failed",
            Self::Deleted => "Deleted",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "Fetching" => Self::Fetching,
            "Queued" => Self::Queued,
            "Paused" => Self::Paused,
            "Downloading" => Self::Downloading,
            "Verifying" => Self::Verifying,
            "Repairing" => Self::Repairing,
            "Unpacking" => Self::Unpacking,
            "RunningScript" => Self::RunningScript,
            "Moving" => Self::Moving,
            "Completed" => Self::Completed,
            "Failed" => Self::Failed,
            "Deleted" => Self::Deleted,
            _ => Self::Queued,
        }
    }

    pub fn is_postproc(self) -> bool {
        matches!(
            self,
            Self::Verifying
                | Self::Repairing
                | Self::Unpacking
                | Self::RunningScript
                | Self::Moving
        )
    }
}

/// Segment download status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SegmentState {
    Pending,
    Verified,
    Missing,
    Failed,
}

impl SegmentState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Verified => "verified",
            Self::Missing => "missing",
            Self::Failed => "failed",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "verified" => Self::Verified,
            "missing" => Self::Missing,
            "failed" => Self::Failed,
            _ => Self::Pending,
        }
    }
}

/// Input source provenance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobSource {
    pub kind: String, // "upload", "url", "local", "watch", "rss", "indexer", "retry"
    pub origin: String,
    pub original_filename: Option<String>,
}

/// Persistent job record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobRecord {
    pub nzo_id: String,
    pub name: String,
    pub source: JobSource,
    pub category: String,
    pub priority: Priority,
    pub pp_level: PostProcessLevel,
    pub script: String,
    pub password: Option<String>,
    pub status: JobStatus,
    pub paused: bool,
    pub fail_message: String,
    pub recovered_incomplete: bool,
    pub recovered_files: usize,
    pub recovered_segments: usize,
    pub warnings: Vec<String>,
    pub content_hash: String,
    pub failure_url: Option<String>,
    pub work_dir: PathBuf,
    pub final_dir: Option<PathBuf>,
    pub queue_order: i64,
    pub created_at: i64,
    pub completed_at: Option<i64>,
    pub bytes_total: u64,
    pub bytes_downloaded: u64,
    pub post_date: Option<i64>,
    pub retry_count: u32,
    pub pre_check_done: bool,
    pub duplicate_of: Option<String>,
    pub published: bool,
    pub stage_log: Vec<StageLogEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StageLogEntry {
    pub name: String,
    pub actions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobFileRecord {
    pub nzo_id: String,
    pub file_index: usize,
    pub filename: String,
    pub subject: String,
    pub poster: String,
    pub post_date: i64,
    pub declared_bytes: u64,
    pub actual_total_size: Option<u64>,
    pub declared_crc32: Option<u32>,
    pub groups: Vec<String>,
    pub is_par2: bool,
    pub is_par2_recovery: bool,
    pub completed: bool,
    pub deleted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobSegmentRecord {
    pub nzo_id: String,
    pub file_index: usize,
    pub seg_number: u32,
    pub message_id: String,
    pub declared_bytes: u64,
    pub state: SegmentState,
    pub offset: Option<u64>,
    pub decoded_len: Option<u64>,
    pub crc32: Option<u32>,
    pub attempts: u32,
}

/// History entry schema (omits deprecated fields completeness/meta/series/id/script_log).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryRecord {
    pub nzo_id: String,
    pub name: String,
    pub nzb_name: String,
    pub category: String,
    pub pp: String,
    pub script: String,
    pub status: String,
    pub fail_message: String,
    pub bytes: u64,
    pub storage: String,
    pub path: String,
    pub completed: i64,
    pub download_time: u64,
    pub postproc_time: u64,
    pub archived: bool,
    pub stage_log: Vec<StageLogEntry>,
    pub retry_count: u32,
    pub password: Option<String>,
    pub failure_url: Option<String>,
    pub content_hash: String,
}

/// Byte totals for the history API's rolling time windows.
#[derive(Default)]
pub struct HistoryTotals {
    pub count: usize,
    pub bytes: u64,
    pub day_bytes: u64,
    pub week_bytes: u64,
    pub month_bytes: u64,
    pub last_update: i64,
}

impl HistoryTotals {
    pub fn record(&mut self, completed: i64, bytes: u64, now: i64) {
        self.count += 1;
        self.bytes = self.bytes.saturating_add(bytes);
        self.last_update = self.last_update.max(completed);
        if completed >= now.saturating_sub(86_400) {
            self.day_bytes = self.day_bytes.saturating_add(bytes);
        }
        if completed >= now.saturating_sub(7 * 86_400) {
            self.week_bytes = self.week_bytes.saturating_add(bytes);
        }
        if completed >= now.saturating_sub(30 * 86_400) {
            self.month_bytes = self.month_bytes.saturating_add(bytes);
        }
    }
}

/// Script execution log entry retrieved via `scriptlog` API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScriptLogRecord {
    pub id: i64,
    pub nzo_id: String,
    pub script_name: String,
    pub stage: String,
    pub exit_code: i32,
    pub output: String,
    pub started_at: i64,
    pub finished_at: i64,
}

/// Server statistics tracking tried/succeeded/failed articles and byte totals.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServerStatsRecord {
    pub server_name: String,
    pub bytes_total: u64,
    pub bytes_day: u64,
    pub bytes_week: u64,
    pub bytes_month: u64,
    pub articles_tried: u64,
    pub articles_success: u64,
    pub articles_failed: u64,
    pub last_error: Option<String>,
}

/// RSS item state stored across polls.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RssItemRecord {
    pub feed_name: String,
    pub guid: String,
    pub title: String,
    pub url: String,
    pub pub_date: i64,
    pub size_bytes: u64,
    pub category: String,
    pub status: String, // "seen", "matched", "downloaded", "rejected"
    pub nzo_id: Option<String>,
}

/// Application warning entry stored for API inspection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WarningEntry {
    pub r#type: String,
    pub text: String,
    pub time: i64,
}

/// SQLite-backed durable state store.
/// Persisted raw URL and serialized add options for a `Fetching` placeholder job.
#[derive(Debug, Clone)]
pub struct PendingFetch {
    pub raw_url: String,
    pub opts_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CleanRestartFileRecord {
    pub file_index: usize,
    pub filename: String,
    pub completed: bool,
    pub file_len: u64,
    pub mtime_sec: Option<i64>,
    pub mtime_nsec: Option<u32>,
    pub ctime_sec: Option<i64>,
    pub ctime_nsec: Option<u32>,
    pub dev: Option<i64>,
    pub ino: Option<i64>,
    pub verified_segment_count: usize,
    pub total_size: Option<u64>,
    pub declared_crc32: Option<u32>,
    pub ranges: Vec<(u64, u64)>,
}

/// Persisted on-disk file entry for a resumable post-processing checkpoint.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PostProcCheckpointFile {
    /// Path relative to `job.work_dir` (e.g. `"release.7z.001"`).
    pub relative_path: String,
    pub file_len: u64,
    /// MD5 of the leading 16 KiB (or the full file when shorter than 16 KiB).
    pub prefix_16k_md5: [u8; 16],
}

/// Durable checkpoint written before post-processing unpacks so a paused job (e.g.
/// waiting for a password after PAR2 renamed obfuscated files) can resume directly
/// in post-processing across restarts without re-downloading articles.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PostProcCheckpoint {
    pub stage: String,
    pub verified_ok: bool,
    pub files: Vec<PostProcCheckpointFile>,
}

pub struct StateStore {
    db_path: PathBuf,
    conn: Mutex<Connection>,
}

impl StateStore {
    pub fn open(db_path: impl AsRef<Path>) -> Result<Self> {
        let db_path = db_path.as_ref().to_path_buf();
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(&db_path).map_err(|e| NzbError::Database(e.to_string()))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA cache_size = -16000;
             PRAGMA temp_store = MEMORY;
             PRAGMA foreign_keys = ON;
             PRAGMA secure_delete = ON;",
        )
        .map_err(|e| NzbError::Database(e.to_string()))?;

        let store = Self {
            db_path,
            conn: Mutex::new(conn),
        };
        store.init_schema()?;
        store.reconcile_par2_recovery_flags(None)?;
        Ok(store)
    }

    /// Re-evaluate persisted `job_files.is_par2` and `job_files.is_par2_recovery` flags using the
    /// strict shared PAR2 parser without touching `job_segments` (preserving all verified segments).
    /// When `nzo_id` is `Some`, only that job's files are checked; when `None`, all jobs are checked.
    pub fn reconcile_par2_recovery_flags(&self, nzo_id: Option<&str>) -> Result<usize> {
        let conn = self.conn.lock();
        Self::reconcile_par2_recovery_flags_on_conn(&conn, nzo_id)
    }

    fn reconcile_par2_recovery_flags_on_conn(
        conn: &Connection,
        nzo_id: Option<&str>,
    ) -> Result<usize> {
        let updates = collect_par2_flag_updates(conn, nzo_id)?;
        if updates.is_empty() {
            return Ok(0);
        }
        let updated = updates.len();
        let mut stmt = conn
            .prepare_cached(
                "UPDATE job_files SET is_par2 = ?1, is_par2_recovery = ?2
                 WHERE nzo_id = ?3 AND file_index = ?4",
            )
            .map_err(db_err)?;
        for (row_nzo, fidx, exp_par2, exp_rec) in updates {
            stmt.execute(params![exp_par2, exp_rec, row_nzo, fidx])
                .map_err(db_err)?;
        }
        Ok(updated)
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    fn init_schema(&self) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS jobs (
                nzo_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                source_json TEXT NOT NULL,
                category TEXT NOT NULL,
                priority INTEGER NOT NULL,
                pp_level INTEGER NOT NULL,
                script TEXT NOT NULL,
                password TEXT,
                status TEXT NOT NULL,
                paused INTEGER NOT NULL,
                fail_message TEXT NOT NULL,
                recovered_incomplete INTEGER NOT NULL,
                recovered_files INTEGER NOT NULL,
                recovered_segments INTEGER NOT NULL,
                warnings_json TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                failure_url TEXT,
                work_dir TEXT NOT NULL,
                final_dir TEXT,
                queue_order INTEGER NOT NULL,
                created_at INTEGER NOT NULL,
                completed_at INTEGER,
                bytes_total INTEGER NOT NULL,
                bytes_downloaded INTEGER NOT NULL,
                post_date INTEGER,
                retry_count INTEGER NOT NULL DEFAULT 0,
                pre_check_done INTEGER NOT NULL DEFAULT 0,
                duplicate_of TEXT,
                published INTEGER NOT NULL DEFAULT 0,
                stage_log_json TEXT NOT NULL DEFAULT '[]',
                nzb_xml TEXT,
                indexer_password TEXT
            );

            CREATE TABLE IF NOT EXISTS job_files (
                nzo_id TEXT NOT NULL,
                file_index INTEGER NOT NULL,
                file_order INTEGER NOT NULL DEFAULT 0,
                filename TEXT NOT NULL,
                subject TEXT NOT NULL,
                poster TEXT NOT NULL,
                post_date INTEGER NOT NULL,
                declared_bytes INTEGER NOT NULL,
                actual_total_size INTEGER,
                declared_crc32 INTEGER,
                groups_json TEXT NOT NULL,
                is_par2 INTEGER NOT NULL,
                is_par2_recovery INTEGER NOT NULL,
                completed INTEGER NOT NULL DEFAULT 0,
                deleted INTEGER NOT NULL DEFAULT 0,
                has_unverified_part_crc INTEGER NOT NULL DEFAULT 0,
                declared_file_crc_conflicted INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (nzo_id, file_index),
                FOREIGN KEY (nzo_id) REFERENCES jobs(nzo_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS job_segments (
                nzo_id TEXT NOT NULL,
                file_index INTEGER NOT NULL,
                seg_number INTEGER NOT NULL,
                message_id TEXT NOT NULL,
                declared_bytes INTEGER NOT NULL,
                state TEXT NOT NULL,
                offset INTEGER,
                decoded_len INTEGER,
                crc32 INTEGER,
                attempts INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (nzo_id, file_index, seg_number),
                FOREIGN KEY (nzo_id) REFERENCES jobs(nzo_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS history (
                nzo_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                nzb_name TEXT NOT NULL,
                category TEXT NOT NULL,
                pp TEXT NOT NULL,
                script TEXT NOT NULL,
                status TEXT NOT NULL,
                fail_message TEXT NOT NULL,
                bytes INTEGER NOT NULL,
                storage TEXT NOT NULL,
                path TEXT NOT NULL,
                completed INTEGER NOT NULL,
                download_time INTEGER NOT NULL,
                postproc_time INTEGER NOT NULL,
                archived INTEGER NOT NULL DEFAULT 0,
                stage_log_json TEXT NOT NULL DEFAULT '[]',
                retry_count INTEGER NOT NULL DEFAULT 0,
                password TEXT,
                failure_url TEXT,
                content_hash TEXT NOT NULL DEFAULT ''
            );

            CREATE INDEX IF NOT EXISTS idx_history_recent
                ON history(completed DESC, nzo_id, bytes, archived);

            CREATE TABLE IF NOT EXISTS script_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nzo_id TEXT NOT NULL,
                script_name TEXT NOT NULL,
                stage TEXT NOT NULL,
                exit_code INTEGER NOT NULL,
                output TEXT NOT NULL,
                started_at INTEGER NOT NULL,
                finished_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS clean_restart_files (
                nzo_id TEXT NOT NULL,
                file_index INTEGER NOT NULL,
                filename TEXT NOT NULL,
                completed INTEGER NOT NULL DEFAULT 0,
                file_len INTEGER NOT NULL,
                mtime_sec INTEGER,
                mtime_nsec INTEGER,
                ctime_sec INTEGER,
                ctime_nsec INTEGER,
                dev INTEGER,
                ino INTEGER,
                verified_segment_count INTEGER NOT NULL,
                total_size INTEGER,
                declared_crc32 INTEGER,
                ranges_json TEXT NOT NULL,
                has_unverified_part_crc INTEGER NOT NULL DEFAULT 0,
                declared_file_crc_conflicted INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (nzo_id, file_index),
                FOREIGN KEY (nzo_id) REFERENCES jobs(nzo_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS clean_restart_par2 (
                nzo_id TEXT PRIMARY KEY,
                snapshot_json TEXT NOT NULL,
                FOREIGN KEY (nzo_id) REFERENCES jobs(nzo_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS postproc_checkpoints (
                nzo_id TEXT PRIMARY KEY,
                checkpoint_json TEXT NOT NULL,
                updated_at INTEGER NOT NULL,
                FOREIGN KEY (nzo_id) REFERENCES jobs(nzo_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS server_stats (
                server_name TEXT PRIMARY KEY,
                bytes_total INTEGER NOT NULL DEFAULT 0,
                bytes_day INTEGER NOT NULL DEFAULT 0,
                bytes_week INTEGER NOT NULL DEFAULT 0,
                bytes_month INTEGER NOT NULL DEFAULT 0,
                articles_tried INTEGER NOT NULL DEFAULT 0,
                articles_success INTEGER NOT NULL DEFAULT 0,
                articles_failed INTEGER NOT NULL DEFAULT 0,
                last_error TEXT
            );

            CREATE TABLE IF NOT EXISTS rss_items (
                feed_name TEXT NOT NULL,
                guid TEXT NOT NULL,
                title TEXT NOT NULL,
                url TEXT NOT NULL,
                pub_date INTEGER NOT NULL,
                size_bytes INTEGER NOT NULL,
                category TEXT NOT NULL,
                status TEXT NOT NULL,
                nzo_id TEXT,
                PRIMARY KEY (feed_name, guid)
            );

            CREATE TABLE IF NOT EXISTS app_warnings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                kind TEXT NOT NULL,
                text TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS pending_fetches (
                nzo_id TEXT PRIMARY KEY REFERENCES jobs(nzo_id) ON DELETE CASCADE,
                raw_url TEXT NOT NULL,
                opts_json TEXT NOT NULL
            );

            -- Monotonic `last_history_update` source. Every write that changes what the
            -- History view shows (final rows, and jobs entering, moving between, or leaving
            -- post-processing stages) bumps it; it survives restarts so pollers never see a
            -- reused value for different content.
            CREATE TABLE IF NOT EXISTS state_meta (
                key TEXT PRIMARY KEY,
                value INTEGER NOT NULL
            );
            INSERT OR IGNORE INTO state_meta (key, value) VALUES ('history_update', 1);
            CREATE TRIGGER IF NOT EXISTS trg_history_update_ins AFTER INSERT ON history
            BEGIN
                UPDATE state_meta SET value = value + 1 WHERE key = 'history_update';
            END;
            CREATE TRIGGER IF NOT EXISTS trg_history_update_upd AFTER UPDATE ON history
            BEGIN
                UPDATE state_meta SET value = value + 1 WHERE key = 'history_update';
            END;
            CREATE TRIGGER IF NOT EXISTS trg_history_update_del AFTER DELETE ON history
            BEGIN
                UPDATE state_meta SET value = value + 1 WHERE key = 'history_update';
            END;
            CREATE TRIGGER IF NOT EXISTS trg_history_update_job_stage
            AFTER UPDATE OF status ON jobs
            WHEN OLD.status IS NOT NEW.status
                AND (OLD.status IN ('Verifying', 'Repairing', 'Unpacking', 'RunningScript', 'Moving')
                  OR NEW.status IN ('Verifying', 'Repairing', 'Unpacking', 'RunningScript', 'Moving'))
            BEGIN
                UPDATE state_meta SET value = value + 1 WHERE key = 'history_update';
            END;
            CREATE TRIGGER IF NOT EXISTS trg_history_update_job_del AFTER DELETE ON jobs
            WHEN OLD.status IN ('Verifying', 'Repairing', 'Unpacking', 'RunningScript', 'Moving')
            BEGIN
                UPDATE state_meta SET value = value + 1 WHERE key = 'history_update';
            END;

            -- Replayable request of a failed URL attempt, kept with its History row so Retry
            -- can fetch the original (unredacted) URL again after the placeholder job is gone.
            CREATE TABLE IF NOT EXISTS retry_sources (
                nzo_id TEXT PRIMARY KEY,
                raw_url TEXT NOT NULL,
                opts_json TEXT NOT NULL
            );
            CREATE TRIGGER IF NOT EXISTS trg_retry_sources_history_del AFTER DELETE ON history
            BEGIN
                DELETE FROM retry_sources WHERE nzo_id = OLD.nzo_id;
            END;
            "#,
        )
        .map_err(|e| NzbError::Database(e.to_string()))?;

        // Idempotent schema upgrade for pre-existing databases lacking ctime columns.
        let mut existing_cols = std::collections::HashSet::new();
        {
            let mut stmt = conn
                .prepare("PRAGMA table_info(clean_restart_files)")
                .map_err(|e| NzbError::Database(e.to_string()))?;
            let rows = stmt
                .query_map([], |r| r.get::<_, String>(1))
                .map_err(|e| NzbError::Database(e.to_string()))?;
            for row in rows {
                existing_cols.insert(row.map_err(|e| NzbError::Database(e.to_string()))?);
            }
        }
        if !existing_cols.contains("ctime_sec") {
            conn.execute(
                "ALTER TABLE clean_restart_files ADD COLUMN ctime_sec INTEGER",
                [],
            )
            .map_err(|e| NzbError::Database(e.to_string()))?;
        }
        if !existing_cols.contains("ctime_nsec") {
            conn.execute(
                "ALTER TABLE clean_restart_files ADD COLUMN ctime_nsec INTEGER",
                [],
            )
            .map_err(|e| NzbError::Database(e.to_string()))?;
        }
        if !existing_cols.contains("has_unverified_part_crc") {
            conn.execute(
                "ALTER TABLE clean_restart_files ADD COLUMN has_unverified_part_crc INTEGER NOT NULL DEFAULT 0",
                [],
            )
            .map_err(|e| NzbError::Database(e.to_string()))?;
        }
        if !existing_cols.contains("declared_file_crc_conflicted") {
            conn.execute(
                "ALTER TABLE clean_restart_files ADD COLUMN declared_file_crc_conflicted INTEGER NOT NULL DEFAULT 0",
                [],
            )
            .map_err(|e| NzbError::Database(e.to_string()))?;
        }

        // Idempotent schema upgrade for pre-existing databases lacking job_files CRC flags.
        let mut job_file_cols = std::collections::HashSet::new();
        {
            let mut stmt = conn
                .prepare("PRAGMA table_info(job_files)")
                .map_err(|e| NzbError::Database(e.to_string()))?;
            let rows = stmt
                .query_map([], |r| r.get::<_, String>(1))
                .map_err(|e| NzbError::Database(e.to_string()))?;
            for row in rows {
                job_file_cols.insert(row.map_err(|e| NzbError::Database(e.to_string()))?);
            }
        }
        if !job_file_cols.contains("has_unverified_part_crc") {
            conn.execute(
                "ALTER TABLE job_files ADD COLUMN has_unverified_part_crc INTEGER NOT NULL DEFAULT 0",
                [],
            )
            .map_err(|e| NzbError::Database(e.to_string()))?;
        }
        if !job_file_cols.contains("declared_file_crc_conflicted") {
            conn.execute(
                "ALTER TABLE job_files ADD COLUMN declared_file_crc_conflicted INTEGER NOT NULL DEFAULT 0",
                [],
            )
            .map_err(|e| NzbError::Database(e.to_string()))?;
        }

        // Idempotent schema upgrade for pre-existing databases lacking jobs.indexer_password.
        let mut job_cols = std::collections::HashSet::new();
        {
            let mut stmt = conn
                .prepare("PRAGMA table_info(jobs)")
                .map_err(|e| NzbError::Database(e.to_string()))?;
            let rows = stmt
                .query_map([], |r| r.get::<_, String>(1))
                .map_err(|e| NzbError::Database(e.to_string()))?;
            for row in rows {
                job_cols.insert(row.map_err(|e| NzbError::Database(e.to_string()))?);
            }
        }
        if !job_cols.contains("indexer_password") {
            conn.execute("ALTER TABLE jobs ADD COLUMN indexer_password TEXT", [])
                .map_err(|e| NzbError::Database(e.to_string()))?;
        }
        Ok(())
    }
}

pub struct ResolvedOrphanMetadata {
    pub name: String,
    pub original_filename: Option<String>,
    pub matched_previous_nzo_id: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct QueueRepairReport {
    pub reset_jobs: usize,
    pub finalized_published_jobs: usize,
    pub finalized_published_ids: Vec<String>,
    pub recovered_orphans: Vec<String>,
    pub unrecoverable_orphans: Vec<PathBuf>,
    #[serde(default)]
    pub pruned_duplicate_orphans: Vec<String>,
    /// Unpublished jobs interrupted after their transfer, handed back to waiting
    /// post-processing so a worker re-checks the files on disk.
    #[serde(default)]
    pub resumed_postproc_ids: Vec<String>,
    /// Published jobs whose script had started without an exit record.
    #[serde(default)]
    pub script_result_unknown_ids: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_state_store_enables_secure_delete() {
        let dir = tempdir().unwrap();
        let store = StateStore::open(dir.path().join("state.db")).unwrap();
        let conn = store.conn.lock();
        let mode: i64 = conn
            .query_row("PRAGMA secure_delete;", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode, 1);
    }

    #[test]
    fn test_clean_restart_state_roundtrip_is_one_shot() {
        let dir = tempdir().unwrap();
        let store = StateStore::open(dir.path().join("state.db")).unwrap();
        let job = JobRecord {
            nzo_id: "nzo_clean_restart".into(),
            name: "CleanRestartJob".into(),
            source: JobSource {
                kind: "file".into(),
                origin: "test.nzb".into(),
                original_filename: Some("test.nzb".into()),
            },
            category: "Default".into(),
            priority: Priority::Normal,
            pp_level: PostProcessLevel::Delete,
            script: "None".into(),
            password: None,
            status: JobStatus::Queued,
            paused: false,
            fail_message: String::new(),
            recovered_incomplete: false,
            recovered_files: 0,
            recovered_segments: 0,
            warnings: Vec::new(),
            content_hash: String::new(),
            failure_url: None,
            work_dir: dir.path().join("work"),
            final_dir: None,
            queue_order: 1,
            created_at: 1_700_000_000,
            completed_at: None,
            bytes_total: 1024,
            bytes_downloaded: 512,
            post_date: None,
            retry_count: 0,
            pre_check_done: false,
            duplicate_of: None,
            published: false,
            stage_log: Vec::new(),
        };
        let empty_nzb = crate::nzb::NzbDocument {
            files: Vec::new(),
            meta: Default::default(),
            content_hash: String::new(),
        };
        store.insert_job(&job, &empty_nzb).unwrap();

        let rec = CleanRestartFileRecord {
            file_index: 1,
            filename: "A.bin".into(),
            completed: false,
            file_len: 512,
            mtime_sec: Some(1_700_000_123),
            mtime_nsec: Some(456_789),
            ctime_sec: Some(1_700_000_124),
            ctime_nsec: Some(111_222),
            dev: Some(10),
            ino: Some(20),
            verified_segment_count: 2,
            total_size: Some(1024),
            declared_crc32: Some(0x1234_5678),
            ranges: vec![(0, 512)],
        };
        store
            .save_clean_restart_state(&job.nzo_id, std::slice::from_ref(&rec), Some("{\"ok\":1}"))
            .unwrap();

        let (files, snap) = store.take_clean_restart_state(&job.nzo_id).unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files.get(&1), Some(&rec));
        assert_eq!(snap.as_deref(), Some("{\"ok\":1}"));

        // One-shot consumption: a second take returns empty so a subsequent crash won't reuse it.
        let (files2, snap2) = store.take_clean_restart_state(&job.nzo_id).unwrap();
        assert!(files2.is_empty());
        assert!(snap2.is_none());
    }

    /// Restart repair: an unpublished job past its transfer waits for post-processing again, a
    /// paused one returns to the Queue, a job a live worker holds is untouched, and a published
    /// job whose script never reported an exit status is Failed when the script must succeed.
    /// A second pass changes nothing.
    #[test]
    fn queue_repair_resumes_postproc_and_flags_unknown_script_results() {
        let dir = tempdir().unwrap();
        let store = StateStore::open(dir.path().join("state.db")).unwrap();
        let empty_nzb = crate::nzb::NzbDocument {
            files: Vec::new(),
            meta: Default::default(),
            content_hash: String::new(),
        };
        let make = |id: &str, status: JobStatus, paused: bool, published: bool| JobRecord {
            nzo_id: id.into(),
            name: id.into(),
            source: JobSource {
                kind: "file".into(),
                origin: format!("{id}.nzb"),
                original_filename: Some(format!("{id}.nzb")),
            },
            category: "*".into(),
            priority: Priority::Normal,
            pp_level: PostProcessLevel::Delete,
            script: "post.sh".into(),
            password: None,
            status,
            paused,
            fail_message: String::new(),
            recovered_incomplete: false,
            recovered_files: 0,
            recovered_segments: 0,
            warnings: Vec::new(),
            content_hash: String::new(),
            failure_url: None,
            work_dir: dir.path().join("downloads").join(id),
            final_dir: published.then(|| dir.path().join("complete").join(id)),
            queue_order: 1,
            created_at: 1_700_000_000,
            completed_at: None,
            bytes_total: 1024,
            bytes_downloaded: 1024,
            post_date: None,
            retry_count: 0,
            pre_check_done: false,
            duplicate_of: None,
            published,
            stage_log: Vec::new(),
        };
        let jobs = [
            make("repairing", JobStatus::Repairing, false, false),
            make("waiting", JobStatus::Verifying, false, false),
            make("paused_pp", JobStatus::Unpacking, true, false),
            make("busy", JobStatus::Unpacking, false, false),
            make("script", JobStatus::RunningScript, false, true),
            make("moving", JobStatus::Moving, false, true),
            make("dl", JobStatus::Downloading, false, false),
        ];
        for job in &jobs {
            store.insert_job(job, &empty_nzb).unwrap();
        }
        let busy: std::collections::HashSet<String> = ["busy".to_string()].into();
        let downloads = dir.path().join("downloads");
        let report = store.queue_repair_with(&downloads, &busy, true).unwrap();
        let status = |id: &str| store.get_job(id).unwrap().unwrap().status;

        assert_eq!(report.resumed_postproc_ids, vec!["repairing", "waiting"]);
        assert_eq!(status("repairing"), JobStatus::Verifying);
        assert_eq!(status("waiting"), JobStatus::Verifying);
        assert_eq!(status("paused_pp"), JobStatus::Paused);
        assert_eq!(status("busy"), JobStatus::Unpacking);
        assert_eq!(status("dl"), JobStatus::Queued);
        assert_eq!(report.script_result_unknown_ids, vec!["script"]);
        let script = store.get_job("script").unwrap().unwrap();
        assert_eq!(script.status, JobStatus::Failed);
        assert_eq!(
            script.fail_message,
            "Files published; script result unknown"
        );
        assert!(script.published);
        assert!(script.stage_log[0].actions[0].starts_with("Script result unknown"));
        assert_eq!(status("moving"), JobStatus::Completed);
        let mut finalized = report.finalized_published_ids.clone();
        finalized.sort();
        assert_eq!(finalized, vec!["moving", "script"]);
        assert!(!store.history_retry_available("script").unwrap());

        let again = store.queue_repair_with(&downloads, &busy, true).unwrap();
        assert!(again.finalized_published_ids.is_empty());
        assert!(again.script_result_unknown_ids.is_empty());
        assert_eq!(again.resumed_postproc_ids, vec!["repairing", "waiting"]);
        assert_eq!(again.reset_jobs, 0);
        assert_eq!(status("repairing"), JobStatus::Verifying);
        assert_eq!(status("busy"), JobStatus::Unpacking);
        assert_eq!(status("paused_pp"), JobStatus::Paused);

        // Without `script_can_fail` the unknown result does not fail the job.
        let other = make("script2", JobStatus::RunningScript, false, true);
        store.insert_job(&other, &empty_nzb).unwrap();
        let report = store.queue_repair_with(&downloads, &busy, false).unwrap();
        assert_eq!(report.script_result_unknown_ids, vec!["script2"]);
        let script2 = store.get_job("script2").unwrap().unwrap();
        assert_eq!(script2.status, JobStatus::Completed);
        assert!(script2.fail_message.is_empty());
    }

    /// Retry hands a failed job to a new attempt ID in one transaction: files, segment states,
    /// script logs and the working directory move with it, and the old History row goes. A
    /// published attempt has nothing left to retry from, and a retried attempt never carries
    /// `published`, so restart repair cannot finalize it.
    #[test]
    fn rekey_failed_job_for_retry_moves_rows_and_clears_published() {
        let dir = tempdir().unwrap();
        let store = StateStore::open(dir.path().join("state.db")).unwrap();
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
 <file poster="p" date="1700000000" subject="&quot;a.bin&quot; yEnc (1/2)">
  <groups><group>alt.test</group></groups>
  <segments>
   <segment bytes="100" number="1">a1@test.invalid</segment>
   <segment bytes="100" number="2">a2@test.invalid</segment>
  </segments>
 </file>
</nzb>"#;
        let doc = crate::nzb::parse_nzb(xml.as_bytes(), false)
            .unwrap()
            .document;
        let job = JobRecord {
            nzo_id: "old_attempt".into(),
            name: "RetryJob".into(),
            source: JobSource {
                kind: "upload".into(),
                origin: String::new(),
                original_filename: Some("a.nzb".into()),
            },
            category: "*".into(),
            priority: Priority::Normal,
            pp_level: PostProcessLevel::Delete,
            script: String::new(),
            password: None,
            status: JobStatus::Failed,
            paused: false,
            fail_message: "Download failed".into(),
            recovered_incomplete: false,
            recovered_files: 0,
            recovered_segments: 0,
            warnings: Vec::new(),
            content_hash: String::new(),
            failure_url: None,
            work_dir: dir.path().join("work"),
            final_dir: None,
            queue_order: 1,
            created_at: 1_700_000_000,
            completed_at: Some(1_700_000_100),
            bytes_total: 200,
            bytes_downloaded: 100,
            post_date: None,
            retry_count: 0,
            pre_check_done: false,
            duplicate_of: None,
            published: true,
            stage_log: Vec::new(),
        };
        store.insert_job(&job, &doc).unwrap();
        store
            .mark_segment_verified("old_attempt", 0, 1, 0, 100, 7)
            .unwrap();
        store
            .insert_script_log(&ScriptLogRecord {
                id: 0,
                nzo_id: "old_attempt".into(),
                script_name: "s.sh".into(),
                stage: "post".into(),
                exit_code: 1,
                output: "boom".into(),
                started_at: 1,
                finished_at: 2,
            })
            .unwrap();
        let hist = HistoryRecord {
            nzo_id: "old_attempt".into(),
            name: "RetryJob".into(),
            nzb_name: "a.nzb".into(),
            category: "*".into(),
            pp: "D".into(),
            script: String::new(),
            status: "Failed".into(),
            fail_message: "Download failed".into(),
            bytes: 100,
            storage: String::new(),
            path: String::new(),
            completed: 1_700_000_100,
            download_time: 1,
            postproc_time: 0,
            archived: false,
            stage_log: vec![],
            retry_count: 0,
            password: None,
            failure_url: None,
            content_hash: String::new(),
        };
        store.upsert_history(&hist).unwrap();
        assert!(!store.history_retry_available("old_attempt").unwrap());
        assert!(!store
            .rekey_failed_job_for_retry("old_attempt", "new_attempt")
            .unwrap());
        let mut unpublished = store.get_job("old_attempt").unwrap().unwrap();
        unpublished.published = false;
        store.update_job(&unpublished).unwrap();
        assert!(store.history_retry_available("old_attempt").unwrap());

        // A new ID that is already in use, or a job that is not Failed, changes nothing.
        assert!(!store
            .rekey_failed_job_for_retry("old_attempt", "old_attempt")
            .unwrap());
        assert!(!store
            .rekey_failed_job_for_retry("nope", "new_attempt")
            .unwrap());

        assert!(store
            .rekey_failed_job_for_retry("old_attempt", "new_attempt")
            .unwrap());
        assert!(store.get_job("old_attempt").unwrap().is_none());
        assert!(store.get_history_item("old_attempt").unwrap().is_none());
        assert!(store.get_job_files("old_attempt").unwrap().is_empty());
        let moved = store.get_job("new_attempt").unwrap().unwrap();
        assert_eq!(moved.work_dir, job.work_dir);
        assert_eq!(store.get_job_files("new_attempt").unwrap().len(), 1);
        assert_eq!(store.get_script_logs("new_attempt").unwrap().len(), 1);
        // A second rekey of the old attempt finds nothing to move.
        assert!(!store
            .rekey_failed_job_for_retry("old_attempt", "third_attempt")
            .unwrap());

        store
            .reset_missing_segments_for_retry("new_attempt", None)
            .unwrap();
        let segs = store.get_file_segments("new_attempt", 0).unwrap();
        assert_eq!(segs[0].state, SegmentState::Verified);
        assert_eq!(segs[1].state, SegmentState::Pending);
        let queued = store.get_job("new_attempt").unwrap().unwrap();
        assert_eq!(queued.status, JobStatus::Queued);
        assert!(!queued.published);
        assert_eq!(queued.retry_count, 1);

        // Restart repair keeps the retried attempt queued instead of finalizing it.
        let report = store.queue_repair(&dir.path().join("downloads")).unwrap();
        assert!(report.finalized_published_ids.is_empty());
        assert_eq!(
            store.get_job("new_attempt").unwrap().unwrap().status,
            JobStatus::Queued
        );
    }

    /// A failed URL fetch keeps its replayable request with the History row; deleting the
    /// row drops it.
    #[test]
    fn failed_fetch_placeholder_keeps_retry_source_until_history_delete() {
        let dir = tempdir().unwrap();
        let store = StateStore::open(dir.path().join("state.db")).unwrap();
        let mut job = JobRecord {
            nzo_id: "url_attempt".into(),
            name: "Trying to fetch NZB from http://idx.invalid/get".into(),
            source: JobSource {
                kind: "url".into(),
                origin: "http://idx.invalid/get".into(),
                original_filename: None,
            },
            category: "*".into(),
            priority: Priority::Normal,
            pp_level: PostProcessLevel::Delete,
            script: String::new(),
            password: None,
            status: JobStatus::Fetching,
            paused: false,
            fail_message: String::new(),
            recovered_incomplete: false,
            recovered_files: 0,
            recovered_segments: 0,
            warnings: Vec::new(),
            content_hash: String::new(),
            failure_url: None,
            work_dir: dir.path().join("url_attempt"),
            final_dir: None,
            queue_order: 1,
            created_at: 1_700_000_000,
            completed_at: None,
            bytes_total: 0,
            bytes_downloaded: 0,
            post_date: None,
            retry_count: 0,
            pre_check_done: false,
            duplicate_of: None,
            published: false,
            stage_log: Vec::new(),
        };
        store
            .insert_placeholder_job_with_fetch(&job, "http://idx.invalid/get?apikey=SECRET", "{}")
            .unwrap();
        assert!(store
            .take_failed_fetch_placeholder("url_attempt")
            .unwrap()
            .is_some());
        assert!(store.get_job("url_attempt").unwrap().is_none());
        let src = store.retry_source("url_attempt").unwrap().unwrap();
        assert_eq!(src.raw_url, "http://idx.invalid/get?apikey=SECRET");
        assert!(store.history_retry_available("url_attempt").unwrap());

        job.status = JobStatus::Failed;
        let hist = HistoryRecord {
            nzo_id: "url_attempt".into(),
            name: job.name.clone(),
            nzb_name: String::new(),
            category: "*".into(),
            pp: "D".into(),
            script: String::new(),
            status: "Failed".into(),
            fail_message: "URL Fetching failed".into(),
            bytes: 0,
            storage: String::new(),
            path: String::new(),
            completed: 1_700_000_100,
            download_time: 0,
            postproc_time: 0,
            archived: false,
            stage_log: vec![],
            retry_count: 0,
            password: None,
            failure_url: None,
            content_hash: String::new(),
        };
        store.upsert_history(&hist).unwrap();
        // Re-writing the row (INSERT OR REPLACE) keeps the source.
        store.upsert_history(&hist).unwrap();
        assert!(store.retry_source("url_attempt").unwrap().is_some());
        assert!(store.delete_history_item("url_attempt").unwrap());
        assert!(store.retry_source("url_attempt").unwrap().is_none());
        assert!(!store.history_retry_available("url_attempt").unwrap());
    }

    #[test]
    fn indexer_password_and_nzb_xml_migrate_and_survive_reopen_and_rekey() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("legacy_state.db");

        // Create a pre-migration `jobs` table lacking `indexer_password`.
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                r#"
                CREATE TABLE jobs (
                    nzo_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    source_json TEXT NOT NULL,
                    category TEXT NOT NULL,
                    priority INTEGER NOT NULL,
                    pp_level INTEGER NOT NULL,
                    script TEXT NOT NULL,
                    password TEXT,
                    status TEXT NOT NULL,
                    paused INTEGER NOT NULL,
                    fail_message TEXT NOT NULL,
                    recovered_incomplete INTEGER NOT NULL,
                    recovered_files INTEGER NOT NULL,
                    recovered_segments INTEGER NOT NULL,
                    warnings_json TEXT NOT NULL,
                    content_hash TEXT NOT NULL,
                    failure_url TEXT,
                    work_dir TEXT NOT NULL,
                    final_dir TEXT,
                    queue_order INTEGER NOT NULL,
                    created_at INTEGER NOT NULL,
                    completed_at INTEGER,
                    bytes_total INTEGER NOT NULL,
                    bytes_downloaded INTEGER NOT NULL,
                    post_date INTEGER,
                    retry_count INTEGER NOT NULL DEFAULT 0,
                    pre_check_done INTEGER NOT NULL DEFAULT 0,
                    duplicate_of TEXT,
                    published INTEGER NOT NULL DEFAULT 0,
                    stage_log_json TEXT NOT NULL DEFAULT '[]',
                    nzb_xml TEXT
                );
                "#,
            )
            .unwrap();
        }

        let store = StateStore::open(&db_path).unwrap();
        {
            let conn = store.conn.lock();
            let mut stmt = conn.prepare("PRAGMA table_info(jobs)").unwrap();
            let cols: Vec<String> = stmt
                .query_map([], |r| r.get::<_, String>(1))
                .unwrap()
                .map(|r| r.unwrap())
                .collect();
            assert!(cols.iter().any(|c| c == "indexer_password"));
        }

        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
 <head>
  <meta type="password">meta-pw</meta>
 </head>
 <file poster="p" date="1700000000" subject="&quot;archive.rar&quot; yEnc (1/1)">
  <groups><group>alt.test</group></groups>
  <segments>
   <segment bytes="100" number="1">seg1@test.invalid</segment>
  </segments>
 </file>
</nzb>"#;
        let doc = crate::nzb::parse_nzb(xml.as_bytes(), false)
            .unwrap()
            .document;

        let job = JobRecord {
            nzo_id: "pw_old".into(),
            name: "PasswordJob".into(),
            source: JobSource {
                kind: "url".into(),
                origin: "http://idx.invalid/get".into(),
                original_filename: Some("pw.nzb".into()),
            },
            category: "*".into(),
            priority: Priority::Normal,
            pp_level: PostProcessLevel::Delete,
            script: String::new(),
            password: None,
            status: JobStatus::Failed,
            paused: false,
            fail_message: "Wrong password".into(),
            recovered_incomplete: false,
            recovered_files: 0,
            recovered_segments: 0,
            warnings: Vec::new(),
            content_hash: doc.content_hash.clone(),
            failure_url: None,
            work_dir: dir.path().join("work_pw"),
            final_dir: None,
            queue_order: 1,
            created_at: 1_700_000_000,
            completed_at: Some(1_700_000_100),
            bytes_total: 100,
            bytes_downloaded: 100,
            post_date: None,
            retry_count: 0,
            pre_check_done: false,
            duplicate_of: None,
            published: false,
            stage_log: Vec::new(),
        };
        store.insert_job(&job, &doc).unwrap();
        assert_eq!(store.get_job_indexer_password("pw_old").unwrap(), None);
        assert_eq!(store.get_job_indexer_password("missing_id").unwrap(), None);
        assert_eq!(store.get_job_nzb_xml("missing_id").unwrap(), None);

        store
            .set_job_indexer_password("pw_old", "header-pw")
            .unwrap();
        assert_eq!(
            store.get_job_indexer_password("pw_old").unwrap().as_deref(),
            Some("header-pw")
        );
        let stored_xml = store
            .get_job_nzb_xml("pw_old")
            .unwrap()
            .expect("nzb_xml should be stored");
        assert!(stored_xml.contains("<meta type=\"password\">meta-pw</meta>"));

        // Replacing a Fetching placeholder populates nzb_xml and preserves indexer_password.
        let mut placeholder = job.clone();
        placeholder.nzo_id = "pw_placeholder".into();
        placeholder.status = JobStatus::Fetching;
        placeholder.queue_order = 2;
        store.insert_placeholder_job(&placeholder).unwrap();
        assert_eq!(store.get_job_nzb_xml("pw_placeholder").unwrap(), None);
        store
            .set_job_indexer_password("pw_placeholder", "placeholder-hdr-pw")
            .unwrap();
        placeholder.status = JobStatus::Queued;
        assert!(store
            .replace_placeholder_job_with_nzb(&placeholder, &doc)
            .unwrap());
        assert_eq!(
            store
                .get_job_indexer_password("pw_placeholder")
                .unwrap()
                .as_deref(),
            Some("placeholder-hdr-pw")
        );
        assert!(store
            .get_job_nzb_xml("pw_placeholder")
            .unwrap()
            .unwrap()
            .contains("<meta type=\"password\">meta-pw</meta>"));

        // Close and reopen StateStore (also verifies migration is idempotent).
        drop(store);
        let store = StateStore::open(&db_path).unwrap();
        assert_eq!(
            store.get_job_indexer_password("pw_old").unwrap().as_deref(),
            Some("header-pw")
        );
        assert!(store
            .get_job_nzb_xml("pw_old")
            .unwrap()
            .unwrap()
            .contains("<meta type=\"password\">meta-pw</meta>"));

        // Rekeying a failed job for retry preserves both indexer_password and nzb_xml.
        assert!(store
            .rekey_failed_job_for_retry("pw_old", "pw_new")
            .unwrap());
        assert_eq!(store.get_job_indexer_password("pw_old").unwrap(), None);
        assert_eq!(store.get_job_nzb_xml("pw_old").unwrap(), None);
        assert_eq!(
            store.get_job_indexer_password("pw_new").unwrap().as_deref(),
            Some("header-pw")
        );
        assert!(store
            .get_job_nzb_xml("pw_new")
            .unwrap()
            .unwrap()
            .contains("<meta type=\"password\">meta-pw</meta>"));

        // Survives another close and reopen after rekey.
        drop(store);
        let store = StateStore::open(&db_path).unwrap();
        assert_eq!(
            store.get_job_indexer_password("pw_new").unwrap().as_deref(),
            Some("header-pw")
        );
        assert!(store
            .get_job_nzb_xml("pw_new")
            .unwrap()
            .unwrap()
            .contains("<meta type=\"password\">meta-pw</meta>"));
    }

    #[test]
    fn deduplicate_job_filename_handles_duplicates_case_and_special_paths() {
        use std::collections::HashSet;

        // Basic duplicates + case-insensitive collision.
        let mut used = HashSet::new();
        let names = ["same.bin", "same.bin", "SAME.BIN"];
        let got: Vec<String> = names
            .iter()
            .map(|n| deduplicate_job_filename(n, &mut used))
            .collect();
        assert_eq!(got, vec!["same.bin", "same.1.bin", "SAME.2.BIN"]);

        // Avoid colliding with an existing `same.1.bin`.
        let mut used = HashSet::new();
        let names = ["same.bin", "same.1.bin", "same.bin"];
        let got: Vec<String> = names
            .iter()
            .map(|n| deduplicate_job_filename(n, &mut used))
            .collect();
        assert_eq!(got, vec!["same.bin", "same.1.bin", "same.2.bin"]);

        // Reverse order: `same.1.bin` arriving after dedup already claimed `same.1.bin`.
        let mut used = HashSet::new();
        let names = ["same.bin", "same.bin", "same.1.bin"];
        let got: Vec<String> = names
            .iter()
            .map(|n| deduplicate_job_filename(n, &mut used))
            .collect();
        assert_eq!(got, vec!["same.bin", "same.1.bin", "same.1.1.bin"]);

        // No extension and dotfiles.
        let mut used = HashSet::new();
        let names = [
            "payload",
            "payload",
            "PAYLOAD",
            ".hidden",
            ".hidden",
            ".hidden.txt",
            ".hidden.txt",
        ];
        let got: Vec<String> = names
            .iter()
            .map(|n| deduplicate_job_filename(n, &mut used))
            .collect();
        assert_eq!(
            got,
            vec![
                "payload",
                "payload.1",
                "PAYLOAD.2",
                ".hidden",
                ".hidden.1",
                ".hidden.txt",
                ".hidden.1.txt",
            ]
        );

        // Subdirectories and mixed path separators.
        let mut used = HashSet::new();
        let names = ["sub/same.bin", "sub/same.bin", "sub\\SAME.BIN"];
        let got: Vec<String> = names
            .iter()
            .map(|n| deduplicate_job_filename(n, &mut used))
            .collect();
        assert_eq!(
            got,
            vec!["sub/same.bin", "sub/same.1.bin", "sub\\SAME.2.BIN"]
        );

        // PAR2 index files and recovery volumes preserve PAR2 classification & slice counts.
        let mut used = HashSet::new();
        let names = [
            "set.par2",
            "set.par2",
            "set.vol0+8.par2",
            "set.vol0+8.par2",
            "SET.VOL0+8.PAR2",
            "set.vol00-08.par2",
            "set.vol00-08.par2",
        ];
        let got: Vec<String> = names
            .iter()
            .map(|n| deduplicate_job_filename(n, &mut used))
            .collect();
        assert_eq!(
            got,
            vec![
                "set.par2",
                "set.1.par2",
                "set.vol0+8.par2",
                "set.1.vol0+8.par2",
                "SET.2.VOL0+8.PAR2",
                "set.vol00-08.par2",
                "set.1.vol00-08.par2",
            ]
        );
        assert!(crate::nzb::is_par2_filename(&got[1]));
        assert!(!crate::nzb::is_par2_recovery_filename(&got[1]));
        assert_eq!(
            crate::nzb::par2_base_stem(&got[1]).as_deref(),
            Some("set.1")
        );

        for rec in [&got[3], &got[4], &got[6]] {
            assert!(crate::nzb::is_par2_filename(rec), "{rec} must stay is_par2");
            assert!(
                crate::nzb::is_par2_recovery_filename(rec),
                "{rec} must stay is_par2_recovery"
            );
            assert_eq!(crate::nzb::par2_volume_slice_count(rec), Some(8));
        }
        assert_eq!(
            crate::nzb::par2_base_stem(&got[3]).as_deref(),
            Some("set.1")
        );
        assert_eq!(
            crate::nzb::par2_base_stem(&got[4]).as_deref(),
            Some("set.2")
        );
    }

    #[test]
    fn insert_job_replace_placeholder_and_merge_retry_deduplicate_filenames() {
        use std::collections::HashSet;

        let make_file = |filename: &str, msg_id: &str| crate::nzb::NzbFile {
            poster: "tester@example.com".into(),
            date: 1_700_000_000,
            subject: format!("\"{filename}\" yEnc (1/1)"),
            filename: filename.into(),
            groups: vec!["alt.binaries.test".into()],
            segments: vec![crate::nzb::NzbSegment {
                number: 1,
                bytes: 1024,
                message_id: msg_id.into(),
            }],
        };

        let make_job = |nzo_id: &str, work_dir: PathBuf, status: JobStatus| JobRecord {
            nzo_id: nzo_id.into(),
            name: format!("Job-{nzo_id}"),
            source: JobSource {
                kind: "file".into(),
                origin: "dup.nzb".into(),
                original_filename: Some("dup.nzb".into()),
            },
            category: "Default".into(),
            priority: Priority::Normal,
            pp_level: PostProcessLevel::Delete,
            script: "None".into(),
            password: None,
            status,
            paused: false,
            fail_message: String::new(),
            recovered_incomplete: false,
            recovered_files: 0,
            recovered_segments: 0,
            warnings: Vec::new(),
            content_hash: String::new(),
            failure_url: None,
            work_dir,
            final_dir: None,
            queue_order: 1,
            created_at: 1_700_000_000,
            completed_at: None,
            bytes_total: 4096,
            bytes_downloaded: 0,
            post_date: None,
            retry_count: 0,
            pre_check_done: false,
            duplicate_of: None,
            published: false,
            stage_log: Vec::new(),
        };

        let dir = tempdir().unwrap();
        let store = StateStore::open(dir.path().join("state.db")).unwrap();

        let nzb = crate::nzb::NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file("same.bin", "m1@example"),
                make_file("same.bin", "m2@example"),
                make_file("SAME.BIN", "m3@example"),
                make_file("s.par2", "m4@example"),
                make_file("s.par2", "m5@example"),
                make_file("s.vol0+4.par2", "m6@example"),
                make_file("s.vol0+4.par2", "m7@example"),
            ],
            content_hash: "h_dup".into(),
        };

        // 1. `insert_job` deduplicates all colliding filenames and preserves PAR2 flags.
        let job = make_job("nzo_dup_1", dir.path().join("w1"), JobStatus::Failed);
        store.insert_job(&job, &nzb).unwrap();
        let files = store.get_job_files("nzo_dup_1").unwrap();
        let fnames: Vec<&str> = files.iter().map(|f| f.filename.as_str()).collect();
        assert_eq!(
            fnames,
            vec![
                "same.bin",
                "same.1.bin",
                "SAME.2.BIN",
                "s.par2",
                "s.1.par2",
                "s.vol0+4.par2",
                "s.1.vol0+4.par2",
            ]
        );
        assert!(files[3].is_par2 && !files[3].is_par2_recovery);
        assert!(files[4].is_par2 && !files[4].is_par2_recovery);
        assert!(files[5].is_par2 && files[5].is_par2_recovery);
        assert!(files[6].is_par2 && files[6].is_par2_recovery);
        assert_eq!(
            store
                .reconcile_par2_recovery_flags(Some("nzo_dup_1"))
                .unwrap(),
            0
        );

        // 2. `replace_placeholder_job_with_nzb` also deduplicates filenames.
        let mut ph = make_job("nzo_dup_ph", dir.path().join("w_ph"), JobStatus::Fetching);
        store.insert_placeholder_job(&ph).unwrap();
        ph.status = JobStatus::Queued;
        let ph_nzb = crate::nzb::NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file("same.bin", "p1@example"),
                make_file("same.bin", "p2@example"),
            ],
            content_hash: "h_ph".into(),
        };
        assert!(store
            .replace_placeholder_job_with_nzb(&ph, &ph_nzb)
            .unwrap());
        let ph_files: Vec<String> = store
            .get_job_files("nzo_dup_ph")
            .unwrap()
            .into_iter()
            .map(|f| f.filename)
            .collect();
        assert_eq!(ph_files, vec!["same.bin", "same.1.bin"]);

        // 3a. `merge_retry_nzb` retrying the same duplicate-filename pair matches existing
        //     `same.bin` and `same.1.bin` without duplicating rows.
        let retry_same_nzb = crate::nzb::NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file("same.bin", "r1@example"),
                make_file("same.bin", "r2@example"),
            ],
            content_hash: "h_r1".into(),
        };
        store
            .merge_retry_nzb("nzo_dup_ph", &retry_same_nzb)
            .unwrap();
        let after_same_retry: Vec<String> = store
            .get_job_files("nzo_dup_ph")
            .unwrap()
            .into_iter()
            .map(|f| f.filename)
            .collect();
        assert_eq!(after_same_retry, vec!["same.bin", "same.1.bin"]);

        // 3b. `merge_retry_nzb` appending new duplicates + a case-only collision (`SAME.BIN`)
        //     against existing `same.bin`/`same.1.bin` never introduces duplicate case-folded names.
        let append_nzb = crate::nzb::NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file("SAME.BIN", "a0@example"),
                make_file("extra.bin", "a1@example"),
                make_file("extra.bin", "a2@example"),
                make_file("EXTRA.BIN", "a3@example"),
            ],
            content_hash: "h_append".into(),
        };
        store.merge_retry_nzb("nzo_dup_ph", &append_nzb).unwrap();
        let after_append: Vec<String> = store
            .get_job_files("nzo_dup_ph")
            .unwrap()
            .into_iter()
            .map(|f| f.filename)
            .collect();
        assert_eq!(
            after_append,
            vec![
                "same.bin",
                "same.1.bin",
                "SAME.2.BIN",
                "extra.bin",
                "extra.1.bin",
                "EXTRA.2.BIN",
            ]
        );
        let unique_lower: HashSet<String> = after_append.iter().map(|s| s.to_lowercase()).collect();
        assert_eq!(unique_lower.len(), after_append.len());
    }

    #[test]
    fn exact_duplicate_nzb_files_are_dropped_in_insert_replace_and_merge_retry() {
        let make_file_segs = |filename: &str, segs: &[(&str, u32, u64)]| crate::nzb::NzbFile {
            poster: "tester@example.com".into(),
            date: 1_700_000_000,
            subject: format!("\"{filename}\" yEnc (1/{})", segs.len().max(1)),
            filename: filename.into(),
            groups: vec!["alt.binaries.test".into()],
            segments: segs
                .iter()
                .map(|&(mid, number, bytes)| crate::nzb::NzbSegment {
                    number,
                    bytes,
                    message_id: mid.into(),
                })
                .collect(),
        };

        let make_job =
            |nzo_id: &str, work_dir: PathBuf, status: JobStatus, bytes_total: u64| JobRecord {
                nzo_id: nzo_id.into(),
                name: format!("Job-{nzo_id}"),
                source: JobSource {
                    kind: "file".into(),
                    origin: "exact_dup.nzb".into(),
                    original_filename: Some("exact_dup.nzb".into()),
                },
                category: "Default".into(),
                priority: Priority::Normal,
                pp_level: PostProcessLevel::Delete,
                script: "None".into(),
                password: None,
                status,
                paused: false,
                fail_message: String::new(),
                recovered_incomplete: false,
                recovered_files: 0,
                recovered_segments: 0,
                warnings: Vec::new(),
                content_hash: String::new(),
                failure_url: None,
                work_dir,
                final_dir: None,
                queue_order: 1,
                created_at: 1_700_000_000,
                completed_at: None,
                bytes_total,
                bytes_downloaded: 0,
                post_date: None,
                retry_count: 0,
                pre_check_done: false,
                duplicate_of: None,
                published: false,
                stage_log: Vec::new(),
            };

        let dir = tempdir().unwrap();
        let store = StateStore::open(dir.path().join("state.db")).unwrap();

        // 1. `insert_job`: exact duplicates (same order, permuted order, angle-bracket/whitespace
        //    variants, or different filename with identical message-ids) are dropped completely,
        //    do not consume dedup suffix slots, keep `file_index` contiguous, and adjust
        //    `bytes_total` accurately. Meanwhile, distinct same-name files (`same.bin`) and
        //    empty-segment synthetic files are preserved.
        let nzb = crate::nzb::NzbDocument {
            meta: Default::default(),
            files: vec![
                // x.bin (kept, fidx=0, 1500 B)
                make_file_segs("x.bin", &[("x-1@ex", 1, 1000), ("x-2@ex", 2, 500)]),
                // exact duplicate of x.bin in same order (dropped)
                make_file_segs("x.bin", &[("x-1@ex", 1, 1000), ("x-2@ex", 2, 500)]),
                // exact duplicate of x.bin with permuted order + whitespace/brackets (dropped)
                make_file_segs("x.bin", &[(" <x-2@ex> ", 1, 500), ("x-1@ex", 2, 1000)]),
                // exact duplicate of x.bin under a different filename (dropped)
                make_file_segs("x_alias.bin", &[("x-2@ex", 2, 500), ("x-1@ex", 1, 1000)]),
                // RAR part1 (kept, fidx=1, 2000 B) + exact dup (dropped -> no nr.part1.1.rar!)
                make_file_segs("nr.part1.rar", &[("r1-1@ex", 1, 2000)]),
                make_file_segs("nr.part1.rar", &[("r1-1@ex", 1, 2000)]),
                // Non-exact duplicate same-name files (BOTH kept: same.bin fidx=2, same.1.bin fidx=3)
                // with an exact dup in between that must NOT consume `.1`!
                make_file_segs("same.bin", &[("c1@ex", 1, 700)]),
                make_file_segs("same.bin", &[("c1@ex", 1, 700)]),
                make_file_segs("same.bin", &[("c2@ex", 1, 800)]),
                // Synthetic empty-segment fixtures must NOT be dropped as duplicates of each other.
                make_file_segs("empty_a.bin", &[]),
                make_file_segs("empty_b.bin", &[]),
            ],
            content_hash: "h_exact".into(),
        };
        assert_eq!(nzb.total_declared_bytes(), 12_200);

        let mut job = make_job(
            "nzo_exact_1",
            dir.path().join("w_exact_1"),
            JobStatus::Queued,
            nzb.total_declared_bytes(),
        );
        job.bytes_downloaded = 9_999; // ensure clamping to adjusted `bytes_total`
        store.insert_job(&job, &nzb).unwrap();

        let stored_job = store.get_job("nzo_exact_1").unwrap().unwrap();
        // Kept bytes = 1500 (x.bin) + 2000 (nr.part1.rar) + 700 (same.bin) + 800 (same.1.bin) = 5000
        assert_eq!(stored_job.bytes_total, 5_000);
        assert_eq!(stored_job.bytes_downloaded, 5_000);
        assert_eq!(
            stored_job
                .bytes_total
                .saturating_sub(stored_job.bytes_downloaded),
            0
        );

        let files = store.get_job_files("nzo_exact_1").unwrap();
        let names_and_indices: Vec<(usize, &str)> = files
            .iter()
            .map(|f| (f.file_index, f.filename.as_str()))
            .collect();
        assert_eq!(
            names_and_indices,
            vec![
                (0, "x.bin"),
                (1, "nr.part1.rar"),
                (2, "same.bin"),
                (3, "same.1.bin"),
                (4, "empty_a.bin"),
                (5, "empty_b.bin"),
            ]
        );
        assert_eq!(store.get_file_segments("nzo_exact_1", 0).unwrap().len(), 2);
        assert_eq!(store.get_file_segments("nzo_exact_1", 1).unwrap().len(), 1);
        assert_eq!(store.get_file_segments("nzo_exact_1", 2).unwrap().len(), 1);
        assert_eq!(store.get_file_segments("nzo_exact_1", 3).unwrap().len(), 1);

        // 2. `replace_placeholder_job_with_nzb`: drops exact duplicates and updates `bytes_total`.
        let mut ph = make_job(
            "nzo_exact_ph",
            dir.path().join("w_exact_ph"),
            JobStatus::Fetching,
            0,
        );
        store.insert_placeholder_job(&ph).unwrap();
        let ph_nzb = crate::nzb::NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file_segs("x.bin", &[("px-1@ex", 1, 600), ("px-2@ex", 2, 400)]),
                make_file_segs("x.bin", &[("px-2@ex", 1, 400), ("px-1@ex", 2, 600)]),
                make_file_segs("same.bin", &[("ps-1@ex", 1, 300)]),
                make_file_segs("same.bin", &[("ps-2@ex", 1, 500)]),
            ],
            content_hash: "h_exact_ph".into(),
        };
        ph.status = JobStatus::Failed;
        ph.bytes_total = ph_nzb.total_declared_bytes(); // 2800 before dedup
        assert!(store
            .replace_placeholder_job_with_nzb(&ph, &ph_nzb)
            .unwrap());

        let stored_ph = store.get_job("nzo_exact_ph").unwrap().unwrap();
        assert_eq!(stored_ph.bytes_total, 1_800); // 1000 + 300 + 500
        assert_eq!(stored_ph.bytes_downloaded, 0);
        let ph_files: Vec<(usize, String)> = store
            .get_job_files("nzo_exact_ph")
            .unwrap()
            .into_iter()
            .map(|f| (f.file_index, f.filename))
            .collect();
        assert_eq!(
            ph_files,
            vec![
                (0, "x.bin".into()),
                (1, "same.bin".into()),
                (2, "same.1.bin".into()),
            ]
        );

        // Mark `x.bin`'s segment 2 missing so we can verify retry resets it to pending
        // even when the retried NZB is skipped as an exact duplicate of existing `x.bin`.
        store
            .mark_segments_state_batch("nzo_exact_ph", 0, &[(2, SegmentState::Missing, 3)])
            .unwrap();

        // 3a. `merge_retry_nzb` re-uploading the exact same NZB (including permuted exact dup)
        //     must insert ZERO duplicate rows, keep `bytes_total` unchanged, and reset missing
        //     segments back to pending.
        let added = store.merge_retry_nzb("nzo_exact_ph", &ph_nzb).unwrap();
        assert_eq!(added, 0);
        let after_exact_retry: Vec<(usize, String)> = store
            .get_job_files("nzo_exact_ph")
            .unwrap()
            .into_iter()
            .map(|f| (f.file_index, f.filename))
            .collect();
        assert_eq!(after_exact_retry, ph_files);
        assert_eq!(
            store.get_job("nzo_exact_ph").unwrap().unwrap().bytes_total,
            1_800
        );
        let x_segs = store.get_file_segments("nzo_exact_ph", 0).unwrap();
        assert!(x_segs
            .iter()
            .all(|s| s.state == SegmentState::Pending && s.attempts == 0));

        // 3a-ii. `merge_retry_nzb_in_place_tx` (on the now-Queued job) also drops exact duplicates.
        let in_place_added = store
            .merge_retry_nzb_in_place_tx("nzo_exact_ph", &ph_nzb, None)
            .unwrap()
            .unwrap();
        assert_eq!(in_place_added, 0);
        assert_eq!(store.get_job_files("nzo_exact_ph").unwrap().len(), 3);

        // 3b. `merge_retry_nzb` with a mixed retry NZB containing:
        //     - exact dup of existing `same.bin` (`ps-1@ex`) twice (must NOT clobber or duplicate)
        //     - replacement for existing `same.1.bin` (`ps-2-new@ex`) (must map to `same.1.bin`)
        //     - brand new file `z.bin` + intra-NZB exact dup of `z.bin` + distinct `z.bin`
        //       (must become `z.bin` and `z.1.bin` with no skipped suffix slot!)
        let mixed_retry_nzb = crate::nzb::NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file_segs("same.bin", &[("ps-1@ex", 1, 300)]),
                make_file_segs("same.bin", &[("ps-1@ex", 1, 300)]),
                make_file_segs("same.bin", &[("ps-2-new@ex", 1, 550)]),
                make_file_segs("z.bin", &[("z1@ex", 1, 200)]),
                make_file_segs("z.bin", &[("z1@ex", 1, 200)]),
                make_file_segs("z.bin", &[("z2@ex", 1, 250)]),
            ],
            content_hash: "h_mixed_retry".into(),
        };
        store
            .merge_retry_nzb("nzo_exact_ph", &mixed_retry_nzb)
            .unwrap();
        let after_mixed: Vec<(usize, String)> = store
            .get_job_files("nzo_exact_ph")
            .unwrap()
            .into_iter()
            .map(|f| (f.file_index, f.filename))
            .collect();
        assert_eq!(
            after_mixed,
            vec![
                (0, "x.bin".into()),
                (1, "same.bin".into()),
                (2, "same.1.bin".into()),
                (3, "z.bin".into()),
                (4, "z.1.bin".into()),
            ]
        );
        // `same.bin` kept `ps-1@ex`, while `same.1.bin` got updated to `ps-2-new@ex`.
        assert_eq!(
            store.get_file_segments("nzo_exact_ph", 1).unwrap()[0].message_id,
            "ps-1@ex"
        );
        assert_eq!(
            store.get_file_segments("nzo_exact_ph", 2).unwrap()[0].message_id,
            "ps-2-new@ex"
        );
        // Total = 1000 (x.bin) + 300 (same.bin) + 550 (same.1.bin) + 200 (z.bin) + 250 (z.1.bin)
        assert_eq!(
            store.get_job("nzo_exact_ph").unwrap().unwrap().bytes_total,
            2_300
        );

        // 3c. Existing file marked `deleted = 1` does NOT block retrying those message-ids
        //     under a fresh filename in `merge_retry_nzb`.
        store.mark_job_file_deleted("nzo_exact_ph", 3).unwrap(); // delete `z.bin` (`z1@ex`)
        let restore_nzb = crate::nzb::NzbDocument {
            meta: Default::default(),
            files: vec![make_file_segs("z_restored.bin", &[("z1@ex", 1, 200)])],
            content_hash: "h_restore".into(),
        };
        let restored = store.merge_retry_nzb("nzo_exact_ph", &restore_nzb).unwrap();
        assert_eq!(restored, 1);
        let final_names: Vec<String> = store
            .get_job_files("nzo_exact_ph")
            .unwrap()
            .into_iter()
            .map(|f| f.filename)
            .collect();
        assert!(final_names.contains(&"z_restored.bin".to_string()));
    }

    #[test]
    fn strip_dedup_filename_suffix_inverts_dedup_and_rejects_legitimate_numbers() {
        use std::collections::HashSet;

        // Positive cases
        let positive_cases = [
            ("x.1.bin", "x.bin"),
            ("x.2.bin", "x.bin"),
            ("x.12.bin", "x.bin"),
            ("nr.part1.1.rar", "nr.part1.rar"),
            ("nr.part01.1.rar", "nr.part01.rar"),
            ("set.1.par2", "set.par2"),
            ("set.1.vol0+8.par2", "set.vol0+8.par2"),
            ("SET.2.VOL0+8.PAR2", "SET.VOL0+8.PAR2"),
            ("set.1.vol00-08.par2", "set.vol00-08.par2"),
            ("payload.1", "payload"),
            ("PAYLOAD.2", "PAYLOAD"),
            (".hidden.1", ".hidden"),
            (".hidden.1.txt", ".hidden.txt"),
            ("sub/x.2.bin", "sub/x.bin"),
            ("sub\\X.3.BIN", "sub\\X.BIN"),
            ("sub/payload.1", "sub/payload"),
            ("sub/set.1.vol0+8.par2", "sub/set.vol0+8.par2"),
            ("same.1.1.bin", "same.1.bin"),
            ("archive.7z.1.001", "archive.7z.001"),
            ("archive.1.r01", "archive.r01"),
            ("foo.1.1", "foo.1"),
            ("foo..1", "foo."),
        ];
        for (input, expected) in positive_cases {
            assert_eq!(
                strip_dedup_filename_suffix(input).as_deref(),
                Some(expected),
                "expected strip_dedup_filename_suffix({input:?}) == Some({expected:?})"
            );
        }

        // Negative cases (must NEVER be stripped)
        let negative_cases = [
            "x.bin",
            "nr.part1.rar",
            "nr.part01.rar",
            "set.par2",
            "set.vol0+8.par2",
            "archive.001",
            "archive.7z.001",
            "archive.r00",
            "archive.r01",
            "file.0.bin",
            "file.01.bin",
            "file.001.bin",
            ".1",
            ".1.bin",
            ".1.vol0+8.par2",
            "sub/.1",
            "sub/",
            "",
            "payload",
            ".hidden",
            "foo.1.",
            "x.999999999999999999999999999999.bin",
        ];
        for input in negative_cases {
            assert_eq!(
                strip_dedup_filename_suffix(input),
                None,
                "expected strip_dedup_filename_suffix({input:?}) == None"
            );
        }

        // Exact inverse property over `deduplicate_job_filename` for diverse filenames.
        let originals = [
            "x.bin",
            "nr.part1.rar",
            "same.1.bin",
            "payload",
            ".hidden",
            ".hidden.txt",
            "sub/same.bin",
            "sub\\SAME.BIN",
            "set.par2",
            "set.vol0+8.par2",
            "SET.VOL0+8.PAR2",
            "set.vol00-08.par2",
            "archive.7z.001",
            "archive.r01",
            "foo.1",
            "foo.",
        ];
        for orig in originals {
            let mut used = HashSet::new();
            let first = deduplicate_job_filename(orig, &mut used);
            let second = deduplicate_job_filename(orig, &mut used);
            let third = deduplicate_job_filename(orig, &mut used);
            assert_eq!(first, orig);
            assert_eq!(
                strip_dedup_filename_suffix(&second).as_deref(),
                Some(orig),
                "second dedup {second:?} did not invert to {orig:?}"
            );
            assert_eq!(
                strip_dedup_filename_suffix(&third).as_deref(),
                Some(orig),
                "third dedup {third:?} did not invert to {orig:?}"
            );
        }
    }

    #[test]
    fn subset_duplicate_nzb_files_are_dropped_in_both_orders_chains_and_merge_retry() {
        let make_file_segs = |filename: &str, segs: &[(&str, u32, u64)]| crate::nzb::NzbFile {
            poster: "tester@example.com".into(),
            date: 1_700_000_000,
            subject: format!("\"{filename}\" yEnc (1/{})", segs.len().max(1)),
            filename: filename.into(),
            groups: vec!["alt.binaries.test".into()],
            segments: segs
                .iter()
                .map(|&(mid, number, bytes)| crate::nzb::NzbSegment {
                    number,
                    bytes,
                    message_id: mid.into(),
                })
                .collect(),
        };

        let make_job =
            |nzo_id: &str, work_dir: PathBuf, status: JobStatus, bytes_total: u64| JobRecord {
                nzo_id: nzo_id.into(),
                name: format!("Job-{nzo_id}"),
                source: JobSource {
                    kind: "file".into(),
                    origin: "subset_dup.nzb".into(),
                    original_filename: Some("subset_dup.nzb".into()),
                },
                category: "Default".into(),
                priority: Priority::Normal,
                pp_level: PostProcessLevel::Delete,
                script: "None".into(),
                password: None,
                status,
                paused: false,
                fail_message: String::new(),
                recovered_incomplete: false,
                recovered_files: 0,
                recovered_segments: 0,
                warnings: Vec::new(),
                content_hash: String::new(),
                failure_url: None,
                work_dir,
                final_dir: None,
                queue_order: 1,
                created_at: 1_700_000_000,
                completed_at: None,
                bytes_total,
                bytes_downloaded: 0,
                post_date: None,
                retry_count: 0,
                pre_check_done: false,
                duplicate_of: None,
                published: false,
                stage_log: Vec::new(),
            };

        let dir = tempdir().unwrap();
        let store = StateStore::open(dir.path().join("state.db")).unwrap();

        // 1. `insert_job`:
        //    - full-before-subset (`sub1`–`sub6`): 9-seg `nr.part2.rar` followed by 8-seg subset
        //      and 3-seg alias subset -> keeps ONLY 9-seg `nr.part2.rar` (no `.1` suffix).
        //    - subset-before-full (`sub7`): 3-seg `nr.part3.rar` BEFORE 5-seg `nr.part3.rar` ->
        //      drops the earlier subset, keeps ONLY 5-seg `nr.part3.rar` (no `.1` suffix).
        //    - 3-way chain (`subset_small ⊂ subset_med ⊂ full` + exact dup of `full`) -> keeps
        //      ONLY the earliest `full` (`chain.bin`, 6 segs, no `.1` suffix).
        //    - sparse 1-seg subset of a 20-seg file (exercises binary-search subset path).
        //    - empty-segment synthetic fixtures -> preserved.
        let sparse_full_mids: Vec<String> = (1..=20).map(|i| format!("sp-{i:02}@ex")).collect();
        let sparse_full_segs: Vec<(&str, u32, u64)> = sparse_full_mids
            .iter()
            .enumerate()
            .map(|(idx, mid)| (mid.as_str(), (idx + 1) as u32, 100))
            .collect();

        let nzb = crate::nzb::NzbDocument {
            meta: Default::default(),
            files: vec![
                // Full-before-subset (`nr.part2.rar`: 9 segs = 9000 B kept)
                make_file_segs(
                    "nr.part2.rar",
                    &[
                        ("r2-1@ex", 1, 1000),
                        ("r2-2@ex", 2, 1000),
                        ("r2-3@ex", 3, 1000),
                        ("r2-4@ex", 4, 1000),
                        ("r2-5@ex", 5, 1000),
                        ("r2-6@ex", 6, 1000),
                        ("r2-7@ex", 7, 1000),
                        ("r2-8@ex", 8, 1000),
                        ("r2-9@ex", 9, 1000),
                    ],
                ),
                // Strict 8-seg subset of `nr.part2.rar` (dropped)
                make_file_segs(
                    "nr.part2.rar",
                    &[
                        ("r2-1@ex", 1, 1000),
                        ("r2-2@ex", 2, 1000),
                        ("r2-3@ex", 3, 1000),
                        ("r2-4@ex", 4, 1000),
                        ("r2-5@ex", 5, 1000),
                        ("r2-6@ex", 6, 1000),
                        ("r2-7@ex", 7, 1000),
                        (" <r2-8@ex> ", 8, 1000),
                    ],
                ),
                // Strict 3-seg subset under an alias filename (dropped)
                make_file_segs(
                    "nr.part2.partial.rar",
                    &[
                        ("r2-9@ex", 1, 1000),
                        ("r2-1@ex", 2, 1000),
                        ("r2-5@ex", 3, 1000),
                    ],
                ),
                // Subset-before-full (`sub7`): 3-seg `nr.part3.rar` BEFORE 5-seg `nr.part3.rar`
                make_file_segs(
                    "nr.part3.rar",
                    &[
                        ("r3-4@ex", 1, 500),
                        ("r3-2@ex", 2, 500),
                        ("r3-1@ex", 3, 500),
                    ],
                ),
                // Full 5-seg `nr.part3.rar` (kept, 2500 B, NO `.1` suffix!)
                make_file_segs(
                    "nr.part3.rar",
                    &[
                        ("r3-1@ex", 1, 500),
                        ("r3-2@ex", 2, 500),
                        ("r3-3@ex", 3, 500),
                        ("r3-4@ex", 4, 500),
                        ("r3-5@ex", 5, 500),
                    ],
                ),
                // 3-way chain: small (2) ⊂ med (4) ⊂ full (6) + trailing exact dup of full
                make_file_segs("chain.bin", &[("ch-2@ex", 1, 200), ("ch-4@ex", 2, 200)]),
                make_file_segs(
                    "chain.bin",
                    &[
                        ("ch-1@ex", 1, 200),
                        ("ch-2@ex", 2, 200),
                        ("ch-3@ex", 3, 200),
                        ("ch-4@ex", 4, 200),
                    ],
                ),
                make_file_segs(
                    "chain.bin",
                    &[
                        ("ch-1@ex", 1, 200),
                        ("ch-2@ex", 2, 200),
                        ("ch-3@ex", 3, 200),
                        ("ch-4@ex", 4, 200),
                        ("ch-5@ex", 5, 200),
                        ("ch-6@ex", 6, 200),
                    ],
                ),
                make_file_segs(
                    "chain_alias_full.bin",
                    &[
                        ("ch-6@ex", 1, 200),
                        ("ch-5@ex", 2, 200),
                        ("ch-4@ex", 3, 200),
                        ("ch-3@ex", 4, 200),
                        ("ch-2@ex", 5, 200),
                        ("ch-1@ex", 6, 200),
                    ],
                ),
                // Sparse 1-seg subset BEFORE 20-seg full file (2000 B kept)
                make_file_segs("sparse.bin", &[("sp-17@ex", 1, 100)]),
                make_file_segs("sparse.bin", &sparse_full_segs),
                // Synthetic empty-segment fixtures must never be dropped
                make_file_segs("empty_1.bin", &[]),
                make_file_segs("empty_2.bin", &[]),
            ],
            content_hash: "h_subset".into(),
        };

        // Expected kept bytes = 9000 (nr.part2.rar) + 2500 (nr.part3.rar) + 1200 (chain.bin) + 2000 (sparse.bin)
        let expected_dedup_bytes = 14_700u64;
        assert_eq!(nzb_deduplicated_declared_bytes(&nzb), expected_dedup_bytes);
        assert!(nzb.total_declared_bytes() > expected_dedup_bytes);

        let mut job = make_job(
            "nzo_sub_1",
            dir.path().join("w_sub_1"),
            JobStatus::Queued,
            nzb.total_declared_bytes(),
        );
        job.bytes_downloaded = 99_999; // must clamp to deduplicated bytes_total
        store.insert_job(&job, &nzb).unwrap();

        let stored_job = store.get_job("nzo_sub_1").unwrap().unwrap();
        assert_eq!(stored_job.bytes_total, expected_dedup_bytes);
        assert_eq!(
            stored_job.bytes_total,
            nzb_deduplicated_declared_bytes(&nzb)
        );
        assert_eq!(stored_job.bytes_downloaded, expected_dedup_bytes);

        let files = store.get_job_files("nzo_sub_1").unwrap();
        let names_and_indices: Vec<(usize, &str)> = files
            .iter()
            .map(|f| (f.file_index, f.filename.as_str()))
            .collect();
        assert_eq!(
            names_and_indices,
            vec![
                (0, "nr.part2.rar"),
                (1, "nr.part3.rar"),
                (2, "chain.bin"),
                (3, "sparse.bin"),
                (4, "empty_1.bin"),
                (5, "empty_2.bin"),
            ]
        );
        assert_eq!(store.get_file_segments("nzo_sub_1", 0).unwrap().len(), 9);
        assert_eq!(store.get_file_segments("nzo_sub_1", 1).unwrap().len(), 5);
        assert_eq!(store.get_file_segments("nzo_sub_1", 2).unwrap().len(), 6);
        assert_eq!(store.get_file_segments("nzo_sub_1", 3).unwrap().len(), 20);

        // 2. Partial overlap that is NOT a subset (`{a, b}` vs `{b, c}`, plus `{p, q}` vs `{p, r}`
        //    and `{p, q}` vs `{p, r, s}` sharing the minimum message_id) -> ALL kept!
        let overlap_nzb = crate::nzb::NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file_segs("ov_ab.bin", &[("a@ex", 1, 300), ("b@ex", 2, 300)]),
                make_file_segs("ov_bc.bin", &[("b@ex", 1, 300), ("c@ex", 2, 300)]),
                make_file_segs("ov_pq.bin", &[("p@ex", 1, 400), ("q@ex", 2, 400)]),
                make_file_segs("ov_pr.bin", &[("p@ex", 1, 400), ("r@ex", 2, 400)]),
                make_file_segs(
                    "ov_prs.bin",
                    &[("p@ex", 1, 400), ("r@ex", 2, 400), ("s@ex", 3, 400)],
                ),
            ],
            content_hash: "h_overlap".into(),
        };
        // Note: `ov_pr` ({p, r}) IS a strict subset of `ov_prs` ({p, r, s}), so `ov_pr` is dropped
        // while `ov_ab`, `ov_bc`, `ov_pq`, and `ov_prs` are ALL kept (none is a subset of another).
        let overlap_expected_bytes = 600 + 600 + 800 + 1200;
        assert_eq!(
            nzb_deduplicated_declared_bytes(&overlap_nzb),
            overlap_expected_bytes
        );

        let ov_job = make_job(
            "nzo_overlap",
            dir.path().join("w_overlap"),
            JobStatus::Queued,
            nzb_deduplicated_declared_bytes(&overlap_nzb),
        );
        store.insert_job(&ov_job, &overlap_nzb).unwrap();
        let ov_files: Vec<(usize, String)> = store
            .get_job_files("nzo_overlap")
            .unwrap()
            .into_iter()
            .map(|f| (f.file_index, f.filename))
            .collect();
        assert_eq!(
            ov_files,
            vec![
                (0, "ov_ab.bin".into()),
                (1, "ov_bc.bin".into()),
                (2, "ov_pq.bin".into()),
                (3, "ov_prs.bin".into()),
            ]
        );
        assert_eq!(
            store.get_job("nzo_overlap").unwrap().unwrap().bytes_total,
            overlap_expected_bytes
        );

        // 3. `replace_placeholder_job_with_nzb` with subset-before-full (`sub7`)
        let mut ph = make_job(
            "nzo_sub_ph",
            dir.path().join("w_sub_ph"),
            JobStatus::Fetching,
            0,
        );
        store.insert_placeholder_job(&ph).unwrap();
        let ph_nzb = crate::nzb::NzbDocument {
            meta: Default::default(),
            files: vec![
                // Subset before full for `nr.part2.rar`
                make_file_segs("nr.part2.rar", &[("m1@ex", 1, 500), ("m2@ex", 2, 500)]),
                make_file_segs(
                    "nr.part2.rar",
                    &[("m1@ex", 1, 500), ("m2@ex", 2, 500), ("m3@ex", 3, 500)],
                ),
                // Incomplete file `nr.part4.rar` (2 segs initially, to be supplemented by retry)
                make_file_segs("nr.part4.rar", &[("p4-1@ex", 1, 400), ("p4-2@ex", 2, 400)]),
            ],
            content_hash: "h_sub_ph".into(),
        };
        assert_eq!(nzb_deduplicated_declared_bytes(&ph_nzb), 2_300);
        ph.status = JobStatus::Failed;
        ph.bytes_total = ph_nzb.total_declared_bytes(); // 3300 before dedup
        assert!(store
            .replace_placeholder_job_with_nzb(&ph, &ph_nzb)
            .unwrap());
        let stored_ph = store.get_job("nzo_sub_ph").unwrap().unwrap();
        assert_eq!(stored_ph.bytes_total, 2_300);
        let ph_files: Vec<(usize, String)> = store
            .get_job_files("nzo_sub_ph")
            .unwrap()
            .into_iter()
            .map(|f| (f.file_index, f.filename))
            .collect();
        assert_eq!(
            ph_files,
            vec![(0, "nr.part2.rar".into()), (1, "nr.part4.rar".into())]
        );

        // Mark seg 3 of `nr.part2.rar` missing and seg 1 of `nr.part4.rar` verified.
        store
            .mark_segments_state_batch("nzo_sub_ph", 0, &[(3, SegmentState::Missing, 2)])
            .unwrap();
        store
            .mark_segments_state_batch("nzo_sub_ph", 1, &[(1, SegmentState::Verified, 1)])
            .unwrap();

        // 4a. `merge_retry_nzb` with strict subsets of existing `nr.part2.rar`:
        //     must insert ZERO new rows, preserve `bytes_total`, and reset missing seg 3 to pending.
        let subset_only_retry = crate::nzb::NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file_segs("nr.part2.rar", &[("m1@ex", 1, 500), ("m2@ex", 2, 500)]),
                make_file_segs("nr.part2.alias.rar", &[(" <m3@ex> ", 1, 500)]),
            ],
            content_hash: "h_sub_retry_only".into(),
        };
        let added = store
            .merge_retry_nzb("nzo_sub_ph", &subset_only_retry)
            .unwrap();
        assert_eq!(added, 0);
        assert_eq!(
            store
                .get_job_files("nzo_sub_ph")
                .unwrap()
                .into_iter()
                .map(|f| (f.file_index, f.filename))
                .collect::<Vec<_>>(),
            ph_files
        );
        assert_eq!(
            store.get_job("nzo_sub_ph").unwrap().unwrap().bytes_total,
            2_300
        );
        assert!(store
            .get_file_segments("nzo_sub_ph", 0)
            .unwrap()
            .iter()
            .all(|s| s.state == SegmentState::Pending && s.attempts == 0));

        // 4b. `merge_retry_nzb_in_place_tx` with:
        //     - strict subset of existing `nr.part2.rar` (must skip AND reserve `nr.part2.rar`
        //       so the distinct same-named `nr.part2.rar` below gets `nr.part2.1.rar`!)
        //     - distinct same-named `nr.part2.rar` (`{m-new-1@ex}`) -> must land at `nr.part2.1.rar`
        //     - intra-NZB subset-before-full for `nr.part4.rar`: `{p4-1, p4-2}` BEFORE `{p4-1, p4-2, p4-3}`
        //       -> intra-NZB dedup drops `{p4-1, p4-2}` first, then `{p4-1, p4-2, p4-3}` merges
        //       cleanly into existing `nr.part4.rar` (preserving verified seg 1 and adding seg 3)!
        let mixed_subset_retry = crate::nzb::NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file_segs("nr.part2.rar", &[("m1@ex", 1, 500)]),
                make_file_segs("nr.part2.rar", &[("m-new-1@ex", 1, 700)]),
                make_file_segs("nr.part4.rar", &[("p4-1@ex", 1, 400), ("p4-2@ex", 2, 400)]),
                make_file_segs(
                    "nr.part4.rar",
                    &[
                        ("p4-1@ex", 1, 400),
                        ("p4-2@ex", 2, 400),
                        ("p4-3@ex", 3, 400),
                    ],
                ),
            ],
            content_hash: "h_sub_retry_mixed".into(),
        };
        store
            .merge_retry_nzb_in_place_tx("nzo_sub_ph", &mixed_subset_retry, None)
            .unwrap()
            .unwrap();

        let after_mixed: Vec<(usize, String)> = store
            .get_job_files("nzo_sub_ph")
            .unwrap()
            .into_iter()
            .map(|f| (f.file_index, f.filename))
            .collect();
        assert_eq!(
            after_mixed,
            vec![
                (0, "nr.part2.rar".into()),
                (1, "nr.part4.rar".into()),
                (2, "nr.part2.1.rar".into()),
            ]
        );
        // Existing `nr.part2.rar` untouched (still 3 segs), `nr.part2.1.rar` has the distinct seg.
        assert_eq!(store.get_file_segments("nzo_sub_ph", 0).unwrap().len(), 3);
        assert_eq!(
            store.get_file_segments("nzo_sub_ph", 2).unwrap()[0].message_id,
            "m-new-1@ex"
        );
        // Existing `nr.part4.rar` now has 3 segs with seg 1 still Verified and seg 3 Pending!
        let p4_segs = store.get_file_segments("nzo_sub_ph", 1).unwrap();
        assert_eq!(p4_segs.len(), 3);
        assert_eq!(p4_segs[0].state, SegmentState::Verified);
        assert_eq!(p4_segs[2].message_id, "p4-3@ex");
        assert_eq!(p4_segs[2].state, SegmentState::Pending);
        // Total = 1500 (nr.part2.rar) + 1200 (nr.part4.rar) + 700 (nr.part2.1.rar) = 3400
        assert_eq!(
            store.get_job("nzo_sub_ph").unwrap().unwrap().bytes_total,
            3_400
        );

        // 4c. Deleted existing file does NOT suppress a retry file whose segments are a subset of it.
        store.mark_job_file_deleted("nzo_sub_ph", 0).unwrap(); // delete `nr.part2.rar` ({m1, m2, m3})
        let deleted_subset_retry = crate::nzb::NzbDocument {
            meta: Default::default(),
            files: vec![make_file_segs(
                "nr.part2.restored.rar",
                &[("m1@ex", 1, 500), ("m2@ex", 2, 500)],
            )],
            content_hash: "h_sub_retry_deleted".into(),
        };
        let restored = store
            .merge_retry_nzb_in_place_tx("nzo_sub_ph", &deleted_subset_retry, None)
            .unwrap()
            .unwrap();
        assert_eq!(restored, 2);
        let final_names: Vec<String> = store
            .get_job_files("nzo_sub_ph")
            .unwrap()
            .into_iter()
            .map(|f| f.filename)
            .collect();
        assert!(final_names.contains(&"nr.part2.restored.rar".to_string()));

        // 5. Empty NZB returns 0 from `nzb_deduplicated_declared_bytes`.
        let empty_nzb = crate::nzb::NzbDocument {
            meta: Default::default(),
            files: Vec::new(),
            content_hash: String::new(),
        };
        assert_eq!(nzb_deduplicated_declared_bytes(&empty_nzb), 0);
    }

    #[test]
    fn test_crc_flags_persistence_and_schema_migration() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("crc_flags.db");

        // Pre-populate legacy schema lacking CRC flag columns to verify idempotent ALTER TABLE upgrade.
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                r#"
                CREATE TABLE jobs (
                    nzo_id TEXT PRIMARY KEY, name TEXT NOT NULL, source_json TEXT NOT NULL,
                    category TEXT NOT NULL, priority INTEGER NOT NULL, pp_level INTEGER NOT NULL,
                    script TEXT NOT NULL, password TEXT, status TEXT NOT NULL, paused INTEGER NOT NULL,
                    fail_message TEXT NOT NULL, recovered_incomplete INTEGER NOT NULL,
                    recovered_files INTEGER NOT NULL, recovered_segments INTEGER NOT NULL,
                    warnings_json TEXT NOT NULL, content_hash TEXT NOT NULL, failure_url TEXT,
                    work_dir TEXT NOT NULL, final_dir TEXT, queue_order INTEGER NOT NULL,
                    created_at INTEGER NOT NULL, completed_at INTEGER, bytes_total INTEGER NOT NULL,
                    bytes_downloaded INTEGER NOT NULL, post_date INTEGER,
                    retry_count INTEGER NOT NULL DEFAULT 0, pre_check_done INTEGER NOT NULL DEFAULT 0,
                    duplicate_of TEXT, published INTEGER NOT NULL DEFAULT 0,
                    stage_log_json TEXT NOT NULL DEFAULT '[]', nzb_xml TEXT
                );
                CREATE TABLE job_files (
                    nzo_id TEXT NOT NULL, file_index INTEGER NOT NULL, file_order INTEGER NOT NULL DEFAULT 0,
                    filename TEXT NOT NULL, subject TEXT NOT NULL, poster TEXT NOT NULL,
                    post_date INTEGER NOT NULL, declared_bytes INTEGER NOT NULL,
                    actual_total_size INTEGER, declared_crc32 INTEGER, groups_json TEXT NOT NULL,
                    is_par2 INTEGER NOT NULL, is_par2_recovery INTEGER NOT NULL,
                    completed INTEGER NOT NULL DEFAULT 0, deleted INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (nzo_id, file_index)
                );
                CREATE TABLE clean_restart_files (
                    nzo_id TEXT NOT NULL, file_index INTEGER NOT NULL, filename TEXT NOT NULL,
                    completed INTEGER NOT NULL DEFAULT 0, file_len INTEGER NOT NULL,
                    mtime_sec INTEGER, mtime_nsec INTEGER, dev INTEGER, ino INTEGER,
                    verified_segment_count INTEGER NOT NULL, total_size INTEGER,
                    declared_crc32 INTEGER, ranges_json TEXT NOT NULL,
                    PRIMARY KEY (nzo_id, file_index)
                );
                "#,
            )
            .unwrap();
        }

        let store = StateStore::open(&db_path).unwrap();
        let job = JobRecord {
            nzo_id: "nzo_crc_flags".into(),
            name: "CrcFlagsJob".into(),
            source: JobSource {
                kind: "file".into(),
                origin: "crc.nzb".into(),
                original_filename: Some("crc.nzb".into()),
            },
            category: "Default".into(),
            priority: Priority::Normal,
            pp_level: PostProcessLevel::Delete,
            script: "None".into(),
            password: None,
            status: JobStatus::Queued,
            paused: false,
            fail_message: String::new(),
            recovered_incomplete: false,
            recovered_files: 0,
            recovered_segments: 0,
            warnings: Vec::new(),
            content_hash: String::new(),
            failure_url: None,
            work_dir: dir.path().join("work"),
            final_dir: None,
            queue_order: 1,
            created_at: 1_700_000_000,
            completed_at: None,
            bytes_total: 2048,
            bytes_downloaded: 0,
            post_date: None,
            retry_count: 0,
            pre_check_done: false,
            duplicate_of: None,
            published: false,
            stage_log: Vec::new(),
        };
        let nzb = crate::nzb::NzbDocument {
            files: vec![crate::nzb::NzbFile {
                poster: "p".into(),
                date: 1_700_000_000,
                subject: "\"payload.bin\" (1/2)".into(),
                filename: "payload.bin".into(),
                groups: vec!["alt.binaries.test".into()],
                segments: vec![crate::nzb::NzbSegment {
                    number: 1,
                    bytes: 1024,
                    message_id: "seg1@ex".into(),
                }],
            }],
            meta: Default::default(),
            content_hash: String::new(),
        };
        store.insert_job(&job, &nzb).unwrap();

        assert!(store
            .get_job_file_crc_flags(&job.nzo_id)
            .unwrap()
            .is_empty());

        // Monotonic updates: setting unverified then conflicted retains both.
        store
            .update_job_file_crc_flags(&job.nzo_id, 0, true, false)
            .unwrap();
        assert_eq!(
            store.get_job_file_crc_flags(&job.nzo_id).unwrap().get(&0),
            Some(&(true, false))
        );
        store
            .update_job_file_crc_flags(&job.nzo_id, 0, false, true)
            .unwrap();
        assert_eq!(
            store.get_job_file_crc_flags(&job.nzo_id).unwrap().get(&0),
            Some(&(true, true))
        );

        // Explicit reset clears both flags.
        store.reset_job_file_crc_flags(&job.nzo_id, 0).unwrap();
        assert!(store
            .get_job_file_crc_flags(&job.nzo_id)
            .unwrap()
            .is_empty());

        // Clean restart checkpoint CRC flags roundtrip and one-shot consumption.
        let rec = CleanRestartFileRecord {
            file_index: 0,
            filename: "payload.bin".into(),
            completed: false,
            file_len: 1024,
            mtime_sec: Some(1_700_000_123),
            mtime_nsec: Some(0),
            ctime_sec: Some(1_700_000_123),
            ctime_nsec: Some(0),
            dev: Some(1),
            ino: Some(2),
            verified_segment_count: 1,
            total_size: Some(2048),
            declared_crc32: None,
            ranges: vec![(0, 1024)],
        };
        let mut clean_flags = HashMap::new();
        clean_flags.insert(0usize, (true, false));
        store
            .save_clean_restart_state_with_crc_flags(
                &job.nzo_id,
                std::slice::from_ref(&rec),
                &clean_flags,
                None,
            )
            .unwrap();
        assert_eq!(
            store
                .get_clean_restart_file_crc_flags(&job.nzo_id)
                .unwrap()
                .get(&0),
            Some(&(true, false))
        );

        let (files, taken_flags, _snap) = store
            .take_clean_restart_state_with_crc_flags(&job.nzo_id)
            .unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(taken_flags.get(&0), Some(&(true, false)));
        assert!(store
            .get_clean_restart_file_crc_flags(&job.nzo_id)
            .unwrap()
            .is_empty());
    }
}
