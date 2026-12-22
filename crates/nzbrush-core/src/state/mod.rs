pub mod backup_scrub;
mod batch;
mod history_page;
mod jobs;
mod payload;
mod perf;
mod records;
mod retry_merge;
mod secret_lifecycle;
mod segment_cleanup;
mod segments;
mod sql;
pub mod volumes;

pub use batch::{
    DownloadDbFlushBatch, FileDbFlushUpdate, SqliteMaintenanceReport, SqliteStorageMetrics,
};
pub use history_page::{HistoryFilter, HistoryPage};
pub use jobs::{QueueFileDetail, QueueMoveReport, QueueMoveTarget};
pub use perf::{DownloadInterval, DownloadTailTelemetry, JobPerfTelemetry, StageTimings};
pub use records::{IndexerApiQuotaReservation, IndexerApiQuotaStatus};
pub use segments::FileSegmentSummary;
pub use sessions::WebSession;

use sql::{collect_par2_flag_updates, db_err, ensure_columns, table_has_column};
pub use sql::{
    deduplicate_job_filename, nzb_deduplicated_declared_bytes, strip_dedup_filename_suffix,
};

use crate::config::secret_store::{is_secret_ref, SecretStore};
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
use std::sync::Arc;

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
            _ => Self::Paused,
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
            "pending" => Self::Pending,
            _ => Self::Failed,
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

impl JobFileRecord {
    pub fn article_date(&self) -> Option<i64> {
        (self.post_date > 0).then_some(self.post_date)
    }

    /// Unknown dates impose no retention constraint on the shared stream.
    pub fn stream_date<'a>(files: impl Iterator<Item = &'a Self>) -> Option<i64> {
        let mut newest = None;
        for file in files {
            newest = newest.max(Some(file.article_date()?));
        }
        newest
    }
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

pub struct RpcJobRef {
    pub parameters: Vec<(String, String)>,
    pub id: i32,
    pub drone: Option<String>,
    pub shared_output: bool,
    pub mode: String,
    pub score: i32,
    pub mark: String,
    pub backup: bool,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub perf_telemetry: Option<JobPerfTelemetry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage_timings: Option<StageTimings>,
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

/// Server statistics tracking tried/succeeded/failed/missing/unclassified articles and byte totals.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServerStatsRecord {
    #[serde(skip)]
    pub volumes: volumes::Volumes,
    pub server_name: String,
    pub bytes_total: u64,
    pub bytes_day: u64,
    pub bytes_week: u64,
    pub bytes_month: u64,
    pub articles_tried: u64,
    pub articles_success: u64,
    pub articles_failed: u64,
    #[serde(default)]
    pub articles_missing: u64,
    #[serde(default)]
    pub articles_unclassified: u64,
    pub last_error: Option<String>,
    #[serde(default)]
    pub quota_baseline_bytes: u64,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url_secret_ref: Option<String>,
    /// Only redacted attributes needed for re-evaluating stored feed items.
    #[serde(skip)]
    pub filter_fields: std::collections::HashMap<String, String>,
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

/// Persisted watch-folder file state so unremovable ingested files, permanently rejected files,
/// and partially ingested multi-NZB containers survive process restarts.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WatchFileStateRecord {
    pub path: String,
    pub file_len: u64,
    pub mtime_sec: Option<i64>,
    pub mtime_nsec: Option<u32>,
    pub status: String,
    pub completed_indices: Vec<usize>,
    pub had_enqueued: bool,
}

pub(super) fn protect_password_opt(
    secret_store: Option<&SecretStore>,
    pw: Option<&str>,
) -> Result<Option<String>> {
    match pw {
        None => Ok(None),
        Some("") => Ok(Some(String::new())),
        Some(s) if is_secret_ref(s) => Ok(Some(s.to_string())),
        Some(s) => match secret_store {
            Some(ss) => Ok(Some(ss.put_secret(s)?)),
            None => Ok(Some(s.to_string())),
        },
    }
}

pub(super) fn resolve_password_opt(
    secret_store: Option<&SecretStore>,
    stored: Option<String>,
) -> Option<String> {
    match stored {
        Some(s) if is_secret_ref(&s) => secret_store
            .and_then(|ss| ss.get_secret(&s).ok().flatten())
            .filter(|v| !v.is_empty()),
        other => other,
    }
}

pub struct StateStore {
    db_path: PathBuf,
    conn: Mutex<Connection>,
    read_pool: Option<batch::ReadConnPool>,
    secret_store: Option<Arc<SecretStore>>,
}

// Version zero is the legacy, column-probed schema. Keep its idempotent
// repairs on every open, but never attempt them on a newer writer's schema.
const STATE_SCHEMA_VERSION: i64 = 1;

fn check_schema_version(conn: &Connection) -> Result<i64> {
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(db_err)?;
    if !(0..=STATE_SCHEMA_VERSION).contains(&version) {
        return Err(NzbError::Database(format!(
            "Unsupported state schema version {version} (maximum {STATE_SCHEMA_VERSION}); use a compatible NZBrush version"
        )));
    }
    Ok(version)
}

impl StateStore {
    pub fn open(db_path: impl AsRef<Path>) -> Result<Self> {
        Self::open_internal(db_path, None)
    }

    pub fn open_with_secret_store(
        db_path: impl AsRef<Path>,
        secret_store: Arc<SecretStore>,
    ) -> Result<Self> {
        Self::open_internal(db_path, Some(secret_store))
    }

    pub fn attach_secret_store(&mut self, secret_store: Arc<SecretStore>) {
        self.secret_store = Some(secret_store);
    }

    fn open_internal(
        db_path: impl AsRef<Path>,
        secret_store: Option<Arc<SecretStore>>,
    ) -> Result<Self> {
        let db_path = db_path.as_ref().to_path_buf();
        let in_memory = batch::is_in_memory_db_path(&db_path);
        if !in_memory {
            if let Some(parent) = db_path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
        }
        let conn = if db_path.as_os_str().is_empty() {
            Connection::open_in_memory()
        } else {
            Connection::open(&db_path)
        }
        .map_err(|e| NzbError::Database(e.to_string()))?;
        check_schema_version(&conn)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA wal_autocheckpoint = 4000;
             PRAGMA journal_size_limit = 16777216;
             PRAGMA busy_timeout = 5000;
             PRAGMA cache_size = -16000;
             PRAGMA temp_store = MEMORY;
             PRAGMA foreign_keys = ON;
             PRAGMA secure_delete = ON;",
        )
        .map_err(|e| NzbError::Database(e.to_string()))?;

        Self::init_schema_on_conn(&conn, secret_store.as_deref())?;
        // Legacy databases have no version fence. Keep unrelated jobs runnable
        // while preventing a status from another version from becoming queued.
        let statuses: Vec<String> =
            sql::query_rows(&conn, "SELECT DISTINCT status FROM jobs", [], |r| r.get(0))?;
        for status in statuses {
            if JobStatus::parse(&status).as_str() != status {
                let isolated = conn.execute(
                    "UPDATE jobs SET status='Paused', paused=1, fail_message='Unknown persisted job status; check database compatibility before resuming' WHERE status=?1", [status]
                ).map_err(db_err)?;
                tracing::error!(isolated, "Paused jobs with unknown persisted status");
            }
        }
        Self::reconcile_par2_recovery_flags_on_conn(&conn, None)?;
        let read_pool = if in_memory {
            None
        } else {
            Some(batch::ReadConnPool::open(&db_path)?)
        };

        Ok(Self {
            db_path,
            conn: Mutex::new(conn),
            read_pool,
            secret_store,
        })
    }

    pub(super) fn protect_password_for_db(&self, pw: Option<&str>) -> Result<Option<String>> {
        protect_password_opt(self.secret_store.as_deref(), pw)
    }

    pub(super) fn resolve_password_from_db(&self, stored: Option<String>) -> Option<String> {
        resolve_password_opt(self.secret_store.as_deref(), stored)
    }

    pub(super) fn resolve_nzb_xml_from_db(&self, stored_xml: &str) -> String {
        secret_lifecycle::resolve_nzb_xml(self.secret_store.as_deref(), stored_xml)
    }

    pub(super) fn resolve_job(&self, mut job: JobRecord) -> JobRecord {
        job.password = self.resolve_password_from_db(job.password);
        job
    }

    pub(super) fn resolve_history(&self, mut rec: HistoryRecord) -> HistoryRecord {
        rec.password = self.resolve_password_from_db(rec.password);
        rec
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

    pub(super) fn init_schema_on_conn(
        conn: &Connection,
        secret_store: Option<&SecretStore>,
    ) -> Result<()> {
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

            CREATE INDEX IF NOT EXISTS idx_published_work_dir ON jobs(work_dir)
                WHERE published=1 AND status='Completed';

            CREATE TABLE IF NOT EXISTS job_payloads (
                nzo_id TEXT PRIMARY KEY,
                nzb_xml TEXT NOT NULL,
                FOREIGN KEY (nzo_id) REFERENCES jobs(nzo_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS job_payload_secret_refs (
                nzo_id TEXT NOT NULL,
                secret_ref TEXT NOT NULL,
                PRIMARY KEY (nzo_id, secret_ref),
                FOREIGN KEY (nzo_id) REFERENCES jobs(nzo_id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_job_payload_secret_refs_ref
                ON job_payload_secret_refs(secret_ref);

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
                content_hash TEXT NOT NULL DEFAULT '',
                perf_json TEXT NOT NULL DEFAULT '',
                stage_timings_json TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_history_recent
                ON history(completed DESC, nzo_id, bytes, archived);

            CREATE TABLE IF NOT EXISTS published_outputs (
                nzo_id TEXT NOT NULL, position INTEGER NOT NULL, path TEXT NOT NULL,
                PRIMARY KEY(nzo_id, position)
            ) WITHOUT ROWID;
            CREATE TRIGGER IF NOT EXISTS trg_output_cleanup AFTER DELETE ON history
            BEGIN DELETE FROM published_outputs WHERE nzo_id = OLD.nzo_id; END;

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

            -- Per-job lookups (`WHERE nzo_id = ? ORDER BY id`); created with IF NOT EXISTS so
            -- databases that predate it gain the index on the next open.
            CREATE INDEX IF NOT EXISTS idx_script_logs_job
                ON script_logs(nzo_id, id);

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
                articles_missing INTEGER NOT NULL DEFAULT 0,
                articles_unclassified INTEGER NOT NULL DEFAULT 0,
                last_error TEXT,
                quota_baseline_bytes INTEGER NOT NULL DEFAULT 0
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
                url_secret_ref TEXT,
                filter_fields TEXT,
                PRIMARY KEY (feed_name, guid)
            );

            CREATE TABLE IF NOT EXISTS rss_feed_state (
                feed_name TEXT PRIMARY KEY,
                initialized_at INTEGER NOT NULL,
                last_poll_at INTEGER NOT NULL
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

            CREATE TABLE IF NOT EXISTS watch_file_state (
                path TEXT PRIMARY KEY,
                file_len INTEGER NOT NULL,
                mtime_sec INTEGER,
                mtime_nsec INTEGER,
                status TEXT NOT NULL,
                completed_indices_json TEXT NOT NULL DEFAULT '[]',
                had_enqueued INTEGER NOT NULL DEFAULT 0,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS rpc_file_ids (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nzo_id TEXT NOT NULL,file_index INTEGER NOT NULL,
                paused INTEGER NOT NULL DEFAULT 0,
                UNIQUE(nzo_id,file_index),
                FOREIGN KEY(nzo_id,file_index) REFERENCES job_files(nzo_id,file_index) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS rpc_pp_params (
                nzo_id TEXT NOT NULL REFERENCES jobs(nzo_id) ON DELETE CASCADE ON UPDATE CASCADE,
                name TEXT NOT NULL COLLATE NOCASE, value TEXT NOT NULL,
                PRIMARY KEY(nzo_id,name)
            );
            CREATE TRIGGER IF NOT EXISTS rpc_drop_history_params AFTER DELETE ON history
            WHEN EXISTS(SELECT 1 FROM jobs WHERE nzo_id=old.nzo_id AND status IN ('Deleted','Completed','Failed'))
            BEGIN DELETE FROM rpc_pp_params WHERE nzo_id=old.nzo_id; END;
            CREATE TABLE IF NOT EXISTS rpc_job_ids (
                rpc_id INTEGER PRIMARY KEY AUTOINCREMENT,
                nzo_id TEXT NOT NULL UNIQUE
            );

            -- Monotonic `last_history_update` source. Every write that changes what the
            -- History view shows (final rows, and jobs entering, moving between, or leaving
            -- post-processing stages) bumps it; it survives restarts so pollers never see a
            -- reused value for different content.
            CREATE TABLE IF NOT EXISTS dupe_candidates (
                nzo_id TEXT PRIMARY KEY REFERENCES jobs(nzo_id) ON DELETE CASCADE ON UPDATE CASCADE,
                bucket BLOB NOT NULL, score INTEGER NOT NULL, rejected INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_job_content_hash ON jobs(content_hash);
            CREATE INDEX IF NOT EXISTS idx_dupe_bucket ON dupe_candidates(bucket);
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
            CREATE TRIGGER IF NOT EXISTS trg_rpc_deleted_fetch_cleanup AFTER DELETE ON history
            WHEN OLD.status='Deleted' AND EXISTS(SELECT 1 FROM jobs WHERE nzo_id=OLD.nzo_id AND status='Deleted')
            BEGIN
                DELETE FROM pending_fetches WHERE nzo_id = OLD.nzo_id;
            END;
            CREATE TRIGGER IF NOT EXISTS trg_retry_sources_history_del AFTER DELETE ON history
            BEGIN
                DELETE FROM retry_sources WHERE nzo_id = OLD.nzo_id;
            END;

            CREATE TABLE IF NOT EXISTS sessions (
                verifier TEXT PRIMARY KEY NOT NULL,
                lifetime_days INTEGER NOT NULL DEFAULT 7,
                revoke_id TEXT NOT NULL UNIQUE,
                username TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                last_seen INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                remote_ip TEXT NOT NULL,
                user_agent TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS indexer_api_calls (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                indexer_id TEXT NOT NULL,
                called_at INTEGER NOT NULL,
                kind TEXT NOT NULL DEFAULT 'search'
            );
            CREATE INDEX IF NOT EXISTS idx_indexer_api_calls_lookup
                ON indexer_api_calls(indexer_id, called_at);
            "#,
        )
        .map_err(|e| NzbError::Database(e.to_string()))?;

        conn.execute_batch(segments::CREATE_TABLE).map_err(db_err)?;

        // Idempotent schema upgrades for pre-existing databases.
        // Pre-existing sessions were issued with a seven-day cookie.
        ensure_columns(
            conn,
            "sessions",
            &[("lifetime_days", "INTEGER NOT NULL DEFAULT 7")],
        )?;
        ensure_columns(
            conn,
            "clean_restart_files",
            &[
                ("ctime_sec", "INTEGER"),
                ("ctime_nsec", "INTEGER"),
                ("has_unverified_part_crc", "INTEGER NOT NULL DEFAULT 0"),
                ("declared_file_crc_conflicted", "INTEGER NOT NULL DEFAULT 0"),
            ],
        )?;
        ensure_columns(
            conn,
            "job_files",
            &[
                ("has_unverified_part_crc", "INTEGER NOT NULL DEFAULT 0"),
                ("declared_file_crc_conflicted", "INTEGER NOT NULL DEFAULT 0"),
            ],
        )?;
        ensure_columns(conn, "jobs", &[("indexer_password", "TEXT")])?;
        ensure_columns(
            conn,
            "rpc_job_ids",
            &[
                ("drone", "TEXT"),
                ("shared_output", "INTEGER NOT NULL DEFAULT 0"),
            ],
        )?;
        ensure_columns(
            conn,
            "dupe_candidates",
            &[
                ("mode", "TEXT NOT NULL DEFAULT 'SCORE'"),
                ("mark", "TEXT NOT NULL DEFAULT 'NONE'"),
                ("backup", "INTEGER NOT NULL DEFAULT 0"),
            ],
        )?;
        let had_articles_unclassified =
            table_has_column(conn, "server_stats", "articles_unclassified")?;
        let server_stats_cols = &[
            ("bytes_total", "INTEGER NOT NULL DEFAULT 0"),
            ("bytes_day", "INTEGER NOT NULL DEFAULT 0"),
            ("bytes_week", "INTEGER NOT NULL DEFAULT 0"),
            ("bytes_month", "INTEGER NOT NULL DEFAULT 0"),
            ("articles_tried", "INTEGER NOT NULL DEFAULT 0"),
            ("articles_success", "INTEGER NOT NULL DEFAULT 0"),
            ("articles_failed", "INTEGER NOT NULL DEFAULT 0"),
            ("last_error", "TEXT"),
            ("quota_baseline_bytes", "INTEGER NOT NULL DEFAULT 0"),
            ("articles_missing", "INTEGER NOT NULL DEFAULT 0"),
            ("articles_unclassified", "INTEGER NOT NULL DEFAULT 0"),
            ("volume_json", "TEXT"),
        ];
        if had_articles_unclassified {
            ensure_columns(conn, "server_stats", server_stats_cols)?;
        } else {
            let tx = conn.unchecked_transaction().map_err(db_err)?;
            ensure_columns(&tx, "server_stats", server_stats_cols)?;
            tx.execute(
                "UPDATE server_stats
                 SET articles_unclassified = MAX(0, articles_failed - articles_missing)
                 WHERE articles_failed > articles_missing",
                [],
            )
            .map_err(db_err)?;
            tx.commit().map_err(db_err)?;
        }
        ensure_columns(
            conn,
            "history",
            &[
                ("perf_json", "TEXT NOT NULL DEFAULT ''"),
                ("stage_timings_json", "TEXT"),
            ],
        )?;
        records::timelines::init(conn)?;
        ensure_columns(
            conn,
            "rss_items",
            &[("url_secret_ref", "TEXT"), ("filter_fields", "TEXT")],
        )?;

        // Migrate any legacy inline `jobs.nzb_xml` payloads out of hot `jobs` rows into
        // cold `job_payloads` and clear `jobs.nzb_xml` so hot updates shed overflow pages.
        let has_inline_xml: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM jobs WHERE nzb_xml IS NOT NULL)",
                [],
                |r| r.get(0),
            )
            .map_err(db_err)?;
        if has_inline_xml {
            let tx = conn.unchecked_transaction().map_err(db_err)?;
            payload::move_inline(&tx, |xml| {
                secret_lifecycle::protect_nzb_xml(secret_store, xml)
            })?;
            tx.execute(
                "UPDATE jobs SET nzb_xml = NULL WHERE nzb_xml IS NOT NULL",
                [],
            )
            .map_err(db_err)?;
            tx.execute(
                "DELETE FROM state_meta WHERE key = ?1",
                params![secret_lifecycle::JOB_PAYLOAD_SECRET_REFS_META_KEY],
            )
            .map_err(db_err)?;
            tx.commit().map_err(db_err)?;
        }
        secret_lifecycle::backfill_job_payload_secret_refs_if_needed(conn)?;
        segment_cleanup::upgrade(conn)?;
        if check_schema_version(conn)? == 0 {
            conn.pragma_update(None, "user_version", STATE_SCHEMA_VERSION)
                .map_err(db_err)?;
        }
        Ok(())
    }

    /// Read an integer metadata value from `state_meta`.
    pub fn get_state_meta_i64(&self, key: &str) -> Result<Option<i64>> {
        let conn = self.read_conn();
        conn.query_row(
            "SELECT value FROM state_meta WHERE key = ?1",
            params![key],
            |r| r.get(0),
        )
        .optional()
        .map_err(db_err)
    }

    /// Persist an integer metadata value into `state_meta`.
    pub fn set_state_meta_i64(&self, key: &str, value: i64) -> Result<()> {
        self.conn
            .lock()
            .execute(
                "INSERT OR REPLACE INTO state_meta (key, value) VALUES (?1, ?2)",
                params![key, value],
            )
            .map_err(db_err)?;
        Ok(())
    }

    /// Save the queue timer and the decision it belongs to in one SQLite statement.
    pub fn save_queue_pause(&self, until: i64, changed_at: i64) -> Result<()> {
        self.conn.lock().execute(
            "INSERT OR REPLACE INTO state_meta(key,value) VALUES ('queue_pause_until',?1),('queue_pause_changed_at',?2)",
            params![until,changed_at],
        ).map_err(db_err)?;
        Ok(())
    }

    /// Return the Unix timestamp (seconds) of the last successful automatic backup, if any.
    pub fn get_auto_backup_last_run(&self) -> Result<Option<i64>> {
        self.get_state_meta_i64(AUTO_BACKUP_LAST_RUN_META_KEY)
    }

    /// Persist the Unix timestamp (seconds) of the last successful automatic backup in `state_meta`.
    pub fn set_auto_backup_last_run(&self, ts: i64) -> Result<()> {
        self.set_state_meta_i64(AUTO_BACKUP_LAST_RUN_META_KEY, ts)
    }
}

const AUTO_BACKUP_LAST_RUN_META_KEY: &str = "auto_backup_last_run";

pub struct ResolvedOrphanMetadata {
    pub name: String,
    pub original_filename: Option<String>,
    pub matched_previous_nzo_id: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct QueueRepairReport {
    /// Queue recovery succeeded, but the download directory could not be listed.
    #[serde(default)]
    pub orphan_scan_failed: bool,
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
mod tests;
#[cfg(test)]
use tests::test_helpers;

mod sessions {
    use crate::state::sql::query_rows;
    use crate::state::*;

    /// Instance-local login metadata. The verifier cannot be used as a cookie.
    #[derive(Clone)]
    pub struct WebSession {
        pub id: String,
        /// None is memory-only, zero is permanent, positive values slide at half life.
        pub lifetime_days: Option<i64>,
        pub revoke_id: String,
        pub username: String,
        pub created_at: i64,
        pub last_seen: i64,
        pub expires_at: i64,
        pub remote_ip: String,
        pub user_agent: String,
    }

    pub(in crate::state) fn active(conn: &Connection, now: i64) -> Result<Vec<WebSession>> {
        query_rows(
            conn,
            "SELECT verifier,revoke_id,username,created_at,last_seen,expires_at,remote_ip,user_agent,lifetime_days
            FROM sessions WHERE expires_at > ?1 AND lifetime_days IN (0,7,15,30)",
            [now],
            |r| {
                Ok(WebSession {
                    id: r.get(0)?,
                    revoke_id: r.get(1)?,
                    username: r.get(2)?,
                    created_at: r.get(3)?,
                    last_seen: r.get(4)?,
                    expires_at: r.get(5)?,
                    remote_ip: r.get(6)?,
                    user_agent: r.get(7)?,
                    lifetime_days: Some(r.get(8)?),
                })
            },
        )
    }

    pub(in crate::state) fn insert(conn: &Connection, s: &WebSession) -> Result<()> {
        conn.execute(
            "INSERT INTO sessions(verifier,revoke_id,username,created_at,last_seen,expires_at,remote_ip,user_agent,lifetime_days)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![
                s.id, s.revoke_id, s.username, s.created_at, s.last_seen, s.expires_at,
                s.remote_ip, s.user_agent, s.lifetime_days
            ],
        ).map_err(db_err)?;
        Ok(())
    }

    impl StateStore {
        pub fn active_web_sessions(&self) -> Result<Vec<WebSession>> {
            let now = Timestamp::now().as_second();
            let conn = self.conn.lock();
            conn.execute("DELETE FROM sessions WHERE expires_at <= ?1", [now])
                .map_err(db_err)?;
            active(&conn, now)
        }

        pub fn create_web_session(&self, session: &WebSession) -> Result<()> {
            let mut conn = self.conn.lock();
            let tx = conn.transaction().map_err(db_err)?;
            tx.execute(
                "DELETE FROM sessions WHERE expires_at <= ?1",
                [session.created_at],
            )
            .map_err(db_err)?;
            insert(&tx, session)?;
            tx.commit().map_err(db_err)
        }

        /// Update only an existing, unexpired session. Never recreate a revoked login.
        pub fn renew_web_session(&self, verifier: &str, now: i64, expires_at: i64) -> Result<bool> {
            self.conn
                .lock()
                .execute(
                    "UPDATE sessions SET last_seen = ?2, expires_at = ?3
                 WHERE verifier = ?1 AND expires_at > ?2 AND expires_at < ?3 AND lifetime_days > 0",
                    params![verifier, now, expires_at],
                )
                .map(|n| n == 1)
                .map_err(db_err)
        }

        pub fn revoke_web_sessions(&self, verifier: Option<&str>) -> Result<()> {
            self.conn
                .lock()
                .execute(
                    "DELETE FROM sessions WHERE ?1 IS NULL OR verifier=?1",
                    [verifier],
                )
                .map_err(db_err)?;
            Ok(())
        }
    }
}
