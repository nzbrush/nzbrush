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

    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Deleted)
    }

    pub fn is_postproc(self) -> bool {
        matches!(
            self,
            Self::Verifying | Self::Repairing | Self::Unpacking | Self::RunningScript | Self::Moving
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
        let mut updates: Vec<(String, i64, i32, i32)> = Vec::new();
        if let Some(id) = nzo_id {
            let mut stmt = conn
                .prepare(
                    "SELECT nzo_id, file_index, filename, is_par2, is_par2_recovery
                     FROM job_files WHERE nzo_id = ?1",
                )
                .map_err(|e| NzbError::Database(e.to_string()))?;
            let rows = stmt
                .query_map(params![id], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i32>(3)? != 0,
                        r.get::<_, i32>(4)? != 0,
                    ))
                })
                .map_err(|e| NzbError::Database(e.to_string()))?;
            for row in rows {
                let (row_nzo, fidx, fname, cur_par2, cur_rec) =
                    row.map_err(|e| NzbError::Database(e.to_string()))?;
                let exp_par2 = crate::nzb::is_par2_filename(&fname);
                let exp_rec = crate::nzb::is_par2_recovery_filename(&fname);
                if exp_par2 != cur_par2 || exp_rec != cur_rec {
                    updates.push((row_nzo, fidx, exp_par2 as i32, exp_rec as i32));
                }
            }
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT nzo_id, file_index, filename, is_par2, is_par2_recovery
                     FROM job_files",
                )
                .map_err(|e| NzbError::Database(e.to_string()))?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i32>(3)? != 0,
                        r.get::<_, i32>(4)? != 0,
                    ))
                })
                .map_err(|e| NzbError::Database(e.to_string()))?;
            for row in rows {
                let (row_nzo, fidx, fname, cur_par2, cur_rec) =
                    row.map_err(|e| NzbError::Database(e.to_string()))?;
                let exp_par2 = crate::nzb::is_par2_filename(&fname);
                let exp_rec = crate::nzb::is_par2_recovery_filename(&fname);
                if exp_par2 != cur_par2 || exp_rec != cur_rec {
                    updates.push((row_nzo, fidx, exp_par2 as i32, exp_rec as i32));
                }
            }
        }

        let updated = updates.len();
        for (row_nzo, fidx, exp_par2, exp_rec) in updates {
            conn.execute(
                "UPDATE job_files SET is_par2 = ?1, is_par2_recovery = ?2
                 WHERE nzo_id = ?3 AND file_index = ?4",
                params![exp_par2, exp_rec, row_nzo, fidx],
            )
            .map_err(|e| NzbError::Database(e.to_string()))?;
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
                nzb_xml TEXT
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
                PRIMARY KEY (nzo_id, file_index),
                FOREIGN KEY (nzo_id) REFERENCES jobs(nzo_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS clean_restart_par2 (
                nzo_id TEXT PRIMARY KEY,
                snapshot_json TEXT NOT NULL,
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
        Ok(())
    }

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
}

fn row_to_job(r: &rusqlite::Row<'_>) -> rusqlite::Result<JobRecord> {
    let source_s: String = r.get(2)?;
    let source: JobSource = serde_json::from_str(&source_s).unwrap_or(JobSource {
        kind: "unknown".into(),
        origin: String::new(),
        original_filename: None,
    });
    let warnings_s: String = r.get(14)?;
    let warnings: Vec<String> = serde_json::from_str(&warnings_s).unwrap_or_default();
    let stage_s: String = r.get(29)?;
    let stage_log: Vec<StageLogEntry> = serde_json::from_str(&stage_s).unwrap_or_default();
    let final_dir_s: Option<String> = r.get(18)?;
    let status_s: String = r.get(8)?;

    Ok(JobRecord {
        nzo_id: r.get(0)?,
        name: r.get(1)?,
        source,
        category: r.get(3)?,
        priority: Priority::from_i32(r.get(4)?).unwrap_or(Priority::Normal),
        pp_level: PostProcessLevel::from_i32(r.get(5)?).unwrap_or(PostProcessLevel::Delete),
        script: r.get(6)?,
        password: r.get(7)?,
        status: JobStatus::parse(&status_s),
        paused: r.get::<_, i32>(9)? != 0,
        fail_message: r.get(10)?,
        recovered_incomplete: r.get::<_, i32>(11)? != 0,
        recovered_files: r.get::<_, i64>(12)? as usize,
        recovered_segments: r.get::<_, i64>(13)? as usize,
        warnings,
        content_hash: r.get(15)?,
        failure_url: r.get(16)?,
        work_dir: PathBuf::from(r.get::<_, String>(17)?),
        final_dir: final_dir_s.map(PathBuf::from),
        queue_order: r.get(19)?,
        created_at: r.get(20)?,
        completed_at: r.get(21)?,
        bytes_total: r.get::<_, i64>(22)? as u64,
        bytes_downloaded: r.get::<_, i64>(23)? as u64,
        post_date: r.get(24)?,
        retry_count: r.get::<_, i64>(25)? as u32,
        pre_check_done: r.get::<_, i32>(26)? != 0,
        duplicate_of: r.get(27)?,
        published: r.get::<_, i32>(28)? != 0,
        stage_log,
    })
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
}
