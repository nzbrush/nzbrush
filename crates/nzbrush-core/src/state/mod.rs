mod jobs;
mod records;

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
