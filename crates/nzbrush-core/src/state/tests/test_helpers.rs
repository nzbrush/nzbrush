use super::super::*;
use crate::nzb::{NzbDocument, NzbFile, NzbMeta, NzbSegment};

pub(in crate::state) const LEGACY_JOBS_WITHOUT_INDEXER_PW_SQL: &str = r#"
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
"#;

pub(in crate::state) fn seed_legacy_sqlite(db_path: &Path, ddl_and_seed_sql: &str) {
    let conn = Connection::open(db_path).unwrap();
    conn.execute_batch(ddl_and_seed_sql).unwrap();
}

impl JobSource {
    pub(in crate::state) fn test_new(
        kind: &str,
        origin: &str,
        original_filename: Option<&str>,
    ) -> Self {
        Self {
            kind: kind.into(),
            origin: origin.into(),
            original_filename: original_filename.map(Into::into),
        }
    }
}

impl JobRecord {
    pub(in crate::state) fn test_new(nzo_id: &str, work_dir: impl Into<PathBuf>) -> Self {
        Self {
            nzo_id: nzo_id.into(),
            name: nzo_id.into(),
            source: JobSource::test_new("upload", "orig.nzb", Some("orig.nzb")),
            category: "*".into(),
            priority: Priority::Normal,
            pp_level: PostProcessLevel::Delete,
            script: String::new(),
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
            work_dir: work_dir.into(),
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
        }
    }

    pub(in crate::state) fn test_failed(
        nzo_id: &str,
        work_dir: impl Into<PathBuf>,
        content_hash: &str,
    ) -> Self {
        Self {
            pp_level: PostProcessLevel::Unpack,
            status: JobStatus::Failed,
            fail_message: "Download failed".into(),
            content_hash: content_hash.into(),
            created_at: 1_650_000_100,
            completed_at: Some(1_650_000_200),
            bytes_total: 512,
            bytes_downloaded: 256,
            post_date: Some(1_650_000_000),
            ..Self::test_new(nzo_id, work_dir)
        }
    }
}

impl JobFileRecord {
    #[allow(dead_code)]
    pub(in crate::state) fn test_new(
        nzo_id: &str,
        file_index: usize,
        filename: &str,
        declared_bytes: u64,
    ) -> Self {
        Self {
            nzo_id: nzo_id.into(),
            file_index,
            filename: filename.into(),
            subject: format!("\"{filename}\" yEnc (1/1)"),
            poster: "p@ex".into(),
            post_date: 1_700_000_000,
            declared_bytes,
            actual_total_size: None,
            declared_crc32: None,
            groups: vec!["alt.binaries.test".into()],
            is_par2: crate::nzb::is_par2_filename(filename),
            is_par2_recovery: crate::nzb::is_par2_recovery_filename(filename),
            completed: false,
            deleted: false,
        }
    }
}

impl HistoryRecord {
    pub(in crate::state) fn test_new(nzo_id: &str, name: &str, status: &str) -> Self {
        Self {
            nzo_id: nzo_id.into(),
            name: name.into(),
            nzb_name: String::new(),
            category: "*".into(),
            pp: "D".into(),
            script: String::new(),
            status: status.into(),
            fail_message: String::new(),
            bytes: 0,
            storage: String::new(),
            path: String::new(),
            completed: 1_700_000_100,
            download_time: 0,
            postproc_time: 0,
            archived: false,
            stage_log: Vec::new(),
            retry_count: 0,
            password: None,
            failure_url: None,
            content_hash: String::new(),
            perf_telemetry: None,
            stage_timings: None,
        }
    }
}

impl CleanRestartFileRecord {
    pub(in crate::state) fn test_new(file_index: usize, filename: &str, file_len: u64) -> Self {
        Self {
            file_index,
            filename: filename.into(),
            completed: false,
            file_len,
            mtime_sec: Some(1_700_000_123),
            mtime_nsec: Some(0),
            ctime_sec: Some(1_700_000_123),
            ctime_nsec: Some(0),
            dev: Some(1),
            ino: Some(1),
            verified_segment_count: 1,
            total_size: Some(file_len),
            declared_crc32: None,
            ranges: vec![(0, file_len)],
        }
    }
}

pub(in crate::state) fn empty_nzb() -> NzbDocument {
    NzbDocument {
        meta: Default::default(),
        files: Vec::new(),
        content_hash: String::new(),
    }
}

pub(in crate::state) fn nzb_doc(content_hash: &str, files: Vec<NzbFile>) -> NzbDocument {
    NzbDocument {
        meta: Default::default(),
        files,
        content_hash: content_hash.into(),
    }
}

pub(in crate::state) fn nzb_doc_with_pw(
    content_hash: &str,
    password: &str,
    files: Vec<NzbFile>,
) -> NzbDocument {
    NzbDocument {
        meta: NzbMeta {
            password: Some(password.into()),
            ..Default::default()
        },
        files,
        content_hash: content_hash.into(),
    }
}

pub(in crate::state) fn nzb_file(
    filename: &str,
    prefix: &str,
    seg_count: u32,
    seg_bytes: u64,
    date: i64,
) -> NzbFile {
    NzbFile {
        poster: "p@ex".into(),
        date,
        subject: format!("\"{filename}\" yEnc (1/{})", seg_count.max(1)),
        filename: filename.into(),
        groups: vec!["alt.binaries.test".into()],
        segments: (1..=seg_count)
            .map(|n| NzbSegment {
                number: n,
                bytes: seg_bytes,
                message_id: format!("{prefix}-{n}@ex"),
            })
            .collect(),
    }
}

pub(in crate::state) fn nzb_file_segs(
    filename: &str,
    date: i64,
    segs: &[(&str, u32, u64)],
) -> NzbFile {
    NzbFile {
        poster: "p@ex".into(),
        date,
        subject: format!("\"{filename}\" yEnc (1/{})", segs.len().max(1)),
        filename: filename.into(),
        groups: vec!["alt.binaries.test".into()],
        segments: segs
            .iter()
            .map(|&(mid, number, bytes)| NzbSegment {
                number,
                bytes,
                message_id: mid.into(),
            })
            .collect(),
    }
}

pub(in crate::state) fn nzb_file_sized(
    filename: &str,
    prefix: &str,
    seg_bytes: &[u64],
    date: i64,
) -> NzbFile {
    NzbFile {
        poster: "p@ex".into(),
        date,
        subject: format!("\"{filename}\" yEnc (1/{})", seg_bytes.len().max(1)),
        filename: filename.into(),
        groups: vec!["alt.binaries.test".into()],
        segments: seg_bytes
            .iter()
            .enumerate()
            .map(|(i, &bytes)| NzbSegment {
                number: (i + 1) as u32,
                bytes,
                message_id: format!("{prefix}-{}@ex", i + 1),
            })
            .collect(),
    }
}

pub(in crate::state) fn mark_file_completed(store: &StateStore, nzo_id: &str, fidx: usize) {
    let segs = store.get_file_segments(nzo_id, fidx).unwrap();
    for s in &segs {
        store
            .mark_segment_verified(nzo_id, fidx, s.seg_number, 0, 120, s.seg_number)
            .unwrap();
    }
    let total = (segs.len() as u64) * 120;
    store
        .update_job_file_meta(nzo_id, fidx, Some(total), None, true)
        .unwrap();
}
