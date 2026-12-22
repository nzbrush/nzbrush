use super::*;
use crate::config::secret_store::extract_secret_refs_from_text;
use crate::nzb::NzbFile;
use rusqlite::{Params, Row, Transaction};
use std::borrow::Cow;
use std::collections::HashSet;

pub(super) const JOB_SELECT_COLS: &str =
    "nzo_id, name, source_json, category, priority, pp_level, script, password,
     status, paused, fail_message, recovered_incomplete, recovered_files,
     recovered_segments, warnings_json, content_hash, failure_url, work_dir,
     final_dir, queue_order, created_at, completed_at, bytes_total,
     bytes_downloaded, post_date, retry_count, pre_check_done, duplicate_of,
     published, stage_log_json";

pub(super) const JOB_FILE_SELECT_COLS: &str =
    "nzo_id, file_index, filename, subject, poster, post_date, declared_bytes,
     actual_total_size, declared_crc32, groups_json, is_par2, is_par2_recovery,
     completed, deleted";

pub(super) const HISTORY_SELECT_COLS: &str =
    "nzo_id, name, nzb_name, category, pp, script, status, fail_message,
     bytes, storage, path, completed, download_time, postproc_time,
     archived, stage_log_json, retry_count, password, failure_url, content_hash, perf_json,
     stage_timings_json";

pub(super) fn table_has_column(conn: &Connection, table: &str, column: &str) -> Result<bool> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info({table})"))
        .map_err(db_err)?;
    let mut rows = stmt.query([]).map_err(db_err)?;
    while let Some(row) = rows.next().map_err(db_err)? {
        if row.get::<_, String>(1).map_err(db_err)? == column {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) fn ensure_columns(
    conn: &Connection,
    table: &str,
    columns: &[(&str, &str)],
) -> Result<()> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info({table})"))
        .map_err(db_err)?;
    let existing: HashSet<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))
        .map_err(db_err)?
        .collect::<rusqlite::Result<_>>()
        .map_err(db_err)?;
    for &(col, def) in columns {
        if !existing.contains(col) {
            conn.execute(&format!("ALTER TABLE {table} ADD COLUMN {col} {def}"), [])
                .map_err(db_err)?;
        }
    }
    Ok(())
}

pub(super) fn query_file_crc_flags(
    conn: &Connection,
    table: &str,
    nzo_id: &str,
) -> Result<HashMap<usize, (bool, bool)>> {
    let sql = format!(
        "SELECT file_index, has_unverified_part_crc, declared_file_crc_conflicted
         FROM {table}
         WHERE nzo_id = ?1
           AND (has_unverified_part_crc != 0 OR declared_file_crc_conflicted != 0)"
    );
    let rows = query_rows(conn, &sql, params![nzo_id], |r| {
        Ok((
            r.get::<_, i64>(0)? as usize,
            (r.get::<_, i32>(1)? != 0, r.get::<_, i32>(2)? != 0),
        ))
    })?;
    Ok(rows.into_iter().collect())
}

pub(super) fn normalize_work_dir_path(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if matches!(
                    out.components().next_back(),
                    Some(std::path::Component::Normal(_))
                ) {
                    out.pop();
                } else if !out.is_absolute() {
                    out.push(comp.as_os_str());
                }
            }
            _ => out.push(comp.as_os_str()),
        }
    }
    out
}

pub(super) fn job_owned_work_dirs(job: &JobRecord) -> Vec<PathBuf> {
    let mut dirs = vec![normalize_work_dir_path(&job.work_dir)];
    if job.source.kind == "orphan" && !job.source.origin.trim().is_empty() {
        let origin_path = Path::new(&job.source.origin);
        let origin_dir = if origin_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("nzb"))
        {
            origin_path.parent()
        } else {
            Some(origin_path)
        };
        if let Some(dir) = origin_dir {
            let norm = normalize_work_dir_path(dir);
            if !dirs.contains(&norm) {
                dirs.push(norm);
            }
        }
    }
    dirs
}

pub(super) fn db_err(e: rusqlite::Error) -> NzbError {
    NzbError::Database(e.to_string())
}

pub(super) fn query_rows<T, P, F>(conn: &Connection, sql: &str, params: P, map: F) -> Result<Vec<T>>
where
    P: Params,
    F: FnMut(&Row<'_>) -> rusqlite::Result<T>,
{
    query_rows_raw(conn, sql, params, map).map_err(db_err)
}

pub(super) fn query_rows_raw<T, P, F>(
    conn: &Connection,
    sql: &str,
    params: P,
    map: F,
) -> rusqlite::Result<Vec<T>>
where
    P: Params,
    F: FnMut(&Row<'_>) -> rusqlite::Result<T>,
{
    let mut stmt = conn.prepare_cached(sql)?;
    let rows = stmt.query_map(params, map)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

// Keep the public parsers infallible, but never silently accept their
// fallback values while decoding durable rows.
impl rusqlite::types::FromSql for JobStatus {
    fn column_result(value: rusqlite::types::ValueRef<'_>) -> rusqlite::types::FromSqlResult<Self> {
        let raw = value.as_str()?;
        let parsed = Self::parse(raw);
        if parsed.as_str() != raw {
            return Err(rusqlite::types::FromSqlError::Other(
                "Unknown persisted job status".into(),
            ));
        }
        Ok(parsed)
    }
}

impl rusqlite::types::FromSql for SegmentState {
    fn column_result(value: rusqlite::types::ValueRef<'_>) -> rusqlite::types::FromSqlResult<Self> {
        let raw = value.as_str()?;
        let parsed = Self::parse(raw);
        if parsed.as_str() != raw {
            return Err(rusqlite::types::FromSqlError::Other(
                "Unknown persisted segment state".into(),
            ));
        }
        Ok(parsed)
    }
}

pub(super) fn row_to_job(r: &Row<'_>) -> rusqlite::Result<JobRecord> {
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

    Ok(JobRecord {
        nzo_id: r.get(0)?,
        name: r.get(1)?,
        source,
        category: r.get(3)?,
        priority: Priority::from_i32(r.get(4)?).unwrap_or(Priority::Normal),
        pp_level: PostProcessLevel::from_i32(r.get(5)?).unwrap_or(PostProcessLevel::Delete),
        script: r.get(6)?,
        password: r.get(7)?,
        status: r.get(8)?,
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

pub(super) fn row_to_fetching_job(
    r: &Row<'_>,
) -> rusqlite::Result<(JobRecord, Option<PendingFetch>)> {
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
}

pub(super) fn row_to_job_file(r: &Row<'_>) -> rusqlite::Result<JobFileRecord> {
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
}

pub(super) fn row_to_segment(r: &Row<'_>) -> rusqlite::Result<JobSegmentRecord> {
    let off: Option<i64> = r.get(6)?;
    let dlen: Option<i64> = r.get(7)?;
    let crc: Option<i64> = r.get(8)?;
    Ok(JobSegmentRecord {
        nzo_id: r.get(0)?,
        file_index: r.get::<_, i64>(1)? as usize,
        seg_number: r.get::<_, i64>(2)? as u32,
        message_id: r.get(3)?,
        declared_bytes: r.get::<_, i64>(4)? as u64,
        state: r.get(5)?,
        offset: off.map(|v| v as u64),
        decoded_len: dlen.map(|v| v as u64),
        crc32: crc.map(|v| v as u32),
        attempts: r.get::<_, i64>(9)? as u32,
    })
}

pub(super) fn row_to_history(r: &Row<'_>) -> rusqlite::Result<HistoryRecord> {
    let sl_s: String = r.get(15)?;
    let stage_log: Vec<StageLogEntry> = serde_json::from_str(&sl_s).unwrap_or_default();
    let perf_s: String = r.get(20)?;
    let perf_telemetry: Option<JobPerfTelemetry> = if perf_s.trim().is_empty() {
        None
    } else {
        serde_json::from_str(&perf_s).ok()
    };
    let stage_timings_s: Option<String> = r.get(21)?;
    let stage_timings: Option<StageTimings> = stage_timings_s
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| serde_json::from_str(s).ok());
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
        perf_telemetry,
        stage_timings,
    })
}

pub(super) fn row_to_script_log(r: &Row<'_>) -> rusqlite::Result<ScriptLogRecord> {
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
}

pub(super) fn row_to_warning(r: &Row<'_>) -> rusqlite::Result<WarningEntry> {
    Ok(WarningEntry {
        r#type: r.get(0)?,
        text: r.get(1)?,
        time: r.get(2)?,
    })
}

pub(super) fn row_to_server_stats(r: &Row<'_>) -> rusqlite::Result<ServerStatsRecord> {
    Ok(ServerStatsRecord {
        volumes: r
            .get::<_, Option<String>>(12)?
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default(),
        server_name: r.get(0)?,
        bytes_total: r.get::<_, i64>(1)? as u64,
        bytes_day: r.get::<_, i64>(2)? as u64,
        bytes_week: r.get::<_, i64>(3)? as u64,
        bytes_month: r.get::<_, i64>(4)? as u64,
        articles_tried: r.get::<_, i64>(5)? as u64,
        articles_success: r.get::<_, i64>(6)? as u64,
        articles_failed: r.get::<_, i64>(7)? as u64,
        articles_missing: r.get::<_, Option<i64>>(10)?.unwrap_or(0).max(0) as u64,
        articles_unclassified: r.get::<_, Option<i64>>(11)?.unwrap_or(0).max(0) as u64,
        last_error: r.get(8)?,
        quota_baseline_bytes: r.get::<_, i64>(9)? as u64,
    })
}

pub(super) fn row_to_rss_item(r: &Row<'_>) -> rusqlite::Result<RssItemRecord> {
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
        url_secret_ref: r.get(9)?,
        filter_fields: r
            .get::<_, Option<String>>(10)?
            .and_then(|json| serde_json::from_str(&json).ok())
            .unwrap_or_default(),
    })
}

pub(super) fn row_to_clean_restart_file(r: &Row<'_>) -> rusqlite::Result<CleanRestartFileRecord> {
    let ranges_s: String = r.get(13)?;
    let ranges: Vec<(u64, u64)> = serde_json::from_str(&ranges_s).unwrap_or_default();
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
}

pub(super) fn row_to_watch_file_state(r: &Row<'_>) -> rusqlite::Result<WatchFileStateRecord> {
    let completed_s: String = r.get(5)?;
    let completed_indices: Vec<usize> = serde_json::from_str(&completed_s).unwrap_or_default();
    Ok(WatchFileStateRecord {
        path: r.get(0)?,
        file_len: r.get::<_, i64>(1)? as u64,
        mtime_sec: r.get(2)?,
        mtime_nsec: r.get::<_, Option<i64>>(3)?.map(|v| v as u32),
        status: r.get(4)?,
        completed_indices,
        had_enqueued: r.get::<_, i32>(6)? != 0,
    })
}

pub(super) struct EncodedJobProgress<'a> {
    job: &'a JobRecord,
    password: Option<String>,
    status: &'static str,
    paused: i32,
    warnings_json: String,
    final_dir: Option<Cow<'a, str>>,
    bytes_total: i64,
    bytes_downloaded: i64,
    pre_check_done: i32,
    published: i32,
    stage_log_json: String,
}

impl<'a> EncodedJobProgress<'a> {
    pub(super) fn new(job: &'a JobRecord, protected_password: Option<String>) -> Self {
        Self {
            job,
            password: protected_password,
            status: job.status.as_str(),
            paused: i32::from(job.paused),
            warnings_json: serde_json::to_string(&job.warnings).unwrap_or_else(|_| "[]".into()),
            final_dir: job.final_dir.as_deref().map(Path::to_string_lossy),
            bytes_total: job.bytes_total as i64,
            bytes_downloaded: job.bytes_downloaded as i64,
            pre_check_done: i32::from(job.pre_check_done),
            published: i32::from(job.published),
            stage_log_json: serde_json::to_string(&job.stage_log).unwrap_or_else(|_| "[]".into()),
        }
    }

    pub(super) fn nzo_id(&self) -> &'a str {
        &self.job.nzo_id
    }
}

pub(super) struct EncodedJob<'a> {
    progress: EncodedJobProgress<'a>,
    source_json: String,
    priority: i32,
    pp_level: i32,
    recovered_incomplete: i32,
    recovered_files: i64,
    recovered_segments: i64,
    work_dir: Cow<'a, str>,
    retry_count: i64,
}

impl<'a> EncodedJob<'a> {
    pub(super) fn new(job: &'a JobRecord, protected_password: Option<String>) -> Self {
        Self {
            progress: EncodedJobProgress::new(job, protected_password),
            source_json: serde_json::to_string(&job.source).unwrap_or_default(),
            priority: job.priority.as_i32(),
            pp_level: job.pp_level.as_i32(),
            recovered_incomplete: i32::from(job.recovered_incomplete),
            recovered_files: job.recovered_files as i64,
            recovered_segments: job.recovered_segments as i64,
            work_dir: job.work_dir.to_string_lossy(),
            retry_count: i64::from(job.retry_count),
        }
    }

    fn full_params(&self) -> [&dyn rusqlite::ToSql; 30] {
        let p = &self.progress;
        [
            &p.job.nzo_id,
            &p.job.name,
            &self.source_json,
            &p.job.category,
            &self.priority,
            &self.pp_level,
            &p.job.script,
            &p.password,
            &p.status,
            &p.paused,
            &p.job.fail_message,
            &self.recovered_incomplete,
            &self.recovered_files,
            &self.recovered_segments,
            &p.warnings_json,
            &p.job.content_hash,
            &p.job.failure_url,
            &self.work_dir,
            &p.final_dir,
            &p.job.queue_order,
            &p.job.created_at,
            &p.job.completed_at,
            &p.bytes_total,
            &p.bytes_downloaded,
            &p.job.post_date,
            &self.retry_count,
            &p.pre_check_done,
            &p.job.duplicate_of,
            &p.published,
            &p.stage_log_json,
        ]
    }
}

pub(super) fn insert_job_row(conn: &Connection, enc: &EncodedJob<'_>) -> Result<()> {
    let sql = format!(
        "INSERT INTO jobs ({JOB_SELECT_COLS}, nzb_xml) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
            ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, NULL
        )"
    );
    conn.execute(&sql, enc.full_params()).map_err(db_err)?;
    Ok(())
}

pub(super) fn replace_fetching_job_row(conn: &Connection, enc: &EncodedJob<'_>) -> Result<()> {
    conn.execute(
        "UPDATE jobs SET
            name = ?2, source_json = ?3, category = ?4, priority = ?5, pp_level = ?6,
            script = ?7, password = ?8, status = ?9, paused = ?10, fail_message = ?11,
            recovered_incomplete = ?12, recovered_files = ?13, recovered_segments = ?14,
            warnings_json = ?15, content_hash = ?16, failure_url = ?17, work_dir = ?18,
            final_dir = ?19, queue_order = ?20, created_at = ?21, completed_at = ?22,
            bytes_total = ?23, bytes_downloaded = ?24, post_date = ?25, retry_count = ?26,
            pre_check_done = ?27, duplicate_of = ?28, published = ?29, stage_log_json = ?30,
            nzb_xml = NULL
         WHERE nzo_id = ?1 AND status = 'Fetching'",
        enc.full_params(),
    )
    .map_err(db_err)?;
    Ok(())
}

/// Return the leading header slice of `nzb_xml` up to `</head>` or the opening `<file` tag,
/// skipping XML comments and CDATA sections so multi-MB `<segments>` bodies are never scanned.
fn nzb_head_prefix(nzb_xml: &str) -> &str {
    let bytes = nzb_xml.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = nzb_xml[pos..].find('<') {
        let i = pos + rel;
        let rest = &nzb_xml[i..];
        if let Some(after_comment) = rest.strip_prefix("<!--") {
            match after_comment.find("-->") {
                Some(end) => {
                    pos = i + 4 + end + 3;
                    continue;
                }
                None => break,
            }
        }
        if let Some(after_cdata) = rest.strip_prefix("<![CDATA[") {
            match after_cdata.find("]]>") {
                Some(end) => {
                    pos = i + 9 + end + 3;
                    continue;
                }
                None => break,
            }
        }
        if bytes.len() >= i + 6
            && bytes[i + 1..i + 6].eq_ignore_ascii_case(b"/head")
            && bytes
                .get(i + 6)
                .is_some_and(|&b| b == b'>' || b.is_ascii_whitespace())
        {
            if let Some(gt) = rest.find('>') {
                return &nzb_xml[..=i + gt];
            }
            return nzb_xml;
        }
        if bytes.len() >= i + 5
            && bytes[i + 1..i + 5].eq_ignore_ascii_case(b"file")
            && bytes
                .get(i + 5)
                .is_some_and(|&b| b == b'>' || b == b'/' || b.is_ascii_whitespace())
        {
            return &nzb_xml[..i];
        }
        pos = i + 1;
    }
    nzb_xml
}

/// Extract all `sec:<id>` references appearing in the `<head>` / pre-`<file>` prefix of `nzb_xml`.
pub(super) fn extract_nzb_head_secret_refs(nzb_xml: &str, out: &mut HashSet<String>) {
    if nzb_xml.is_empty() {
        return;
    }
    extract_secret_refs_from_text(nzb_head_prefix(nzb_xml), out);
}

/// Keep `job_payload_secret_refs` atomically synchronized with `job_payloads` for `nzo_id`.
fn sync_job_payload_secret_refs_on_conn(
    conn: &Connection,
    nzo_id: &str,
    nzb_xml: &str,
) -> Result<()> {
    conn.prepare_cached("DELETE FROM job_payload_secret_refs WHERE nzo_id = ?1")
        .map_err(db_err)?
        .execute(params![nzo_id])
        .map_err(db_err)?;
    if nzb_xml.is_empty() {
        return Ok(());
    }
    let mut refs = HashSet::new();
    extract_nzb_head_secret_refs(nzb_xml, &mut refs);
    if !refs.is_empty() {
        let mut ins = conn
            .prepare_cached(
                "INSERT OR IGNORE INTO job_payload_secret_refs (nzo_id, secret_ref)
                 VALUES (?1, ?2)",
            )
            .map_err(db_err)?;
        for secret_ref in refs {
            ins.execute(params![nzo_id, secret_ref]).map_err(db_err)?;
        }
    }
    Ok(())
}

pub(super) fn upsert_job_payload(conn: &Connection, nzo_id: &str, nzb_xml: &str) -> Result<()> {
    store_encoded_payload(conn, nzo_id, nzb_xml, payload::encode(nzb_xml)?)
}

pub(super) fn store_encoded_payload(
    conn: &Connection,
    nzo_id: &str,
    nzb_xml: &str,
    encoded: rusqlite::types::Value,
) -> Result<()> {
    if nzb_xml.is_empty() {
        conn.execute(
            "DELETE FROM job_payloads WHERE nzo_id = ?1",
            params![nzo_id],
        )
        .map_err(db_err)?;
        conn.execute(
            "DELETE FROM job_payload_secret_refs WHERE nzo_id = ?1",
            params![nzo_id],
        )
        .map_err(db_err)?;
    } else {
        conn.execute(
            "INSERT OR REPLACE INTO job_payloads (nzo_id, nzb_xml) VALUES (?1, ?2)",
            params![nzo_id, encoded],
        )
        .map_err(db_err)?;
        sync_job_payload_secret_refs_on_conn(conn, nzo_id, nzb_xml)?;
    }
    Ok(())
}

pub(super) const UPSERT_SERVER_STATS_SQL: &str = r#"
    INSERT OR REPLACE INTO server_stats (
        server_name, bytes_total, bytes_day, bytes_week, bytes_month,
        articles_tried, articles_success, articles_failed, last_error,
        quota_baseline_bytes, articles_missing, articles_unclassified, volume_json
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
"#;

pub(super) fn update_job_row(conn: &Connection, enc: &EncodedJobProgress<'_>) -> Result<()> {
    conn.execute(
        "UPDATE jobs SET
            name = ?2, category = ?3, priority = ?4, pp_level = ?5, script = ?6,
            password = ?7, status = ?8, paused = ?9, fail_message = ?10,
            warnings_json = ?11, final_dir = ?12, queue_order = ?13,
            completed_at = ?14, bytes_total = ?15, bytes_downloaded = ?16,
            retry_count = ?17, pre_check_done = ?18, published = ?19,
            stage_log_json = ?20
         WHERE nzo_id = ?1",
        params![
            enc.job.nzo_id,
            enc.job.name,
            enc.job.category,
            enc.job.priority.as_i32(),
            enc.job.pp_level.as_i32(),
            enc.job.script,
            enc.password,
            enc.status,
            enc.paused,
            enc.job.fail_message,
            enc.warnings_json,
            enc.final_dir,
            enc.job.queue_order,
            enc.job.completed_at,
            enc.bytes_total,
            enc.bytes_downloaded,
            i64::from(enc.job.retry_count),
            enc.pre_check_done,
            enc.published,
            enc.stage_log_json,
        ],
    )
    .map_err(db_err)?;
    Ok(())
}

pub(super) fn update_job_progress_row(
    conn: &Connection,
    enc: &EncodedJobProgress<'_>,
) -> Result<()> {
    conn.execute(
        "UPDATE jobs SET status = ?2, paused = ?3, fail_message = ?4, warnings_json = ?5,
            final_dir = ?6, completed_at = ?7, bytes_total = ?8, bytes_downloaded = ?9,
            pre_check_done = ?10, published = ?11, stage_log_json = ?12
         WHERE nzo_id = ?1",
        params![
            enc.job.nzo_id,
            enc.status,
            enc.paused,
            enc.job.fail_message,
            enc.warnings_json,
            enc.final_dir,
            enc.job.completed_at,
            enc.bytes_total,
            enc.bytes_downloaded,
            enc.pre_check_done,
            enc.published,
            enc.stage_log_json,
        ],
    )
    .map_err(db_err)?;
    Ok(())
}

pub(super) const INSERT_JOB_FILE_SQL: &str = r#"
    INSERT INTO job_files (
        nzo_id, file_index, file_order, filename, subject, poster, post_date,
        declared_bytes, groups_json, is_par2, is_par2_recovery
    ) VALUES (?1, ?2, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
"#;

pub(super) const INSERT_JOB_SEGMENT_SQL: &str = r#"
    INSERT INTO job_segments (
        nzo_id, file_index, seg_number, message_id, declared_bytes, state
    ) VALUES (?1, ?2, ?3, ?4, ?5, 'pending')
"#;

const SEGMENT_INSERT_BATCH: usize = 16;

fn insert_job_segments_batch_sql() -> &'static str {
    static SQL: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    SQL.get_or_init(|| {
        use std::fmt::Write;
        let mut s = String::from(
            "INSERT INTO job_segments (nzo_id, file_index, seg_number, message_id, declared_bytes, state) VALUES ",
        );
        for i in 0..SEGMENT_INSERT_BATCH {
            if i > 0 {
                s.push_str(", ");
            }
            let base = 3 + i * 3;
            let _ = write!(
                s,
                "(?1, ?2, ?{base}, ?{}, ?{}, 'pending')",
                base + 1,
                base + 2
            );
        }
        s
    })
}

pub(crate) fn normalized_filename_key(name: &str) -> String {
    name.replace('\\', "/").to_lowercase()
}

#[inline]
pub(super) fn split_dir_and_leaf(path: &str) -> (&str, &str) {
    match path.rfind(['/', '\\']) {
        Some(pos) => (&path[..=pos], &path[pos + 1..]),
        None => ("", path),
    }
}

#[inline]
pub(super) fn trimmed_filename_leaf(path: &str) -> &str {
    split_dir_and_leaf(path).1.trim()
}

pub(super) fn leaf_has_ext_in(filename: &str, exts: &[&str]) -> bool {
    let Some((stem, ext)) = trimmed_filename_leaf(filename).rsplit_once('.') else {
        return false;
    };
    !stem.is_empty() && !ext.is_empty() && exts.iter().any(|k| ext.eq_ignore_ascii_case(k))
}

const ARCHIVE_OR_PARITY_EXTS: &[&str] = &[
    "rar", "rev", "7z", "zip", "tar", "tgz", "tbz2", "txz", "gz", "bz2", "xz", "lz4", "zst",
    "par2", "par", "sfv", "md5", "sha1", "sha256",
];

/// Returns `true` for any archive, split-archive volume, or parity/checksum filename
/// (matched case-insensitively on its basename) whose bytes cannot safely be mixed
/// across incompatible releases.
pub(super) fn is_archive_or_split_member_filename(filename: &str) -> bool {
    let leaf = split_dir_and_leaf(filename).1;
    let Some((stem, ext)) = leaf.rsplit_once('.') else {
        return false;
    };
    if stem.is_empty() || ext.is_empty() {
        return false;
    }
    if ARCHIVE_OR_PARITY_EXTS
        .iter()
        .any(|k| ext.eq_ignore_ascii_case(k))
    {
        return true;
    }
    let bytes = ext.as_bytes();
    if (3..=4).contains(&bytes.len()) && bytes.iter().all(u8::is_ascii_digit) {
        return true;
    }
    bytes.len() >= 3
        && (b'r'..=b'z').contains(&bytes[0].to_ascii_lowercase())
        && bytes[1..].iter().all(u8::is_ascii_digit)
}

use crate::par2::split_dedup_stem_and_suffix;

/// Deterministically deduplicate a job filename against `used_lower` (case-insensitive and
/// path-separator normalized so it is collision-free on APFS, NTFS, and ext4).
///
/// - First occurrence of `same.bin` returns `"same.bin"`.
/// - Subsequent collisions receive `.1`, `.2`, ... before the extension (e.g., `"same.1.bin"`,
///   `"payload.1"`, `".hidden.1"`, `"sub/same.1.bin"`, `"set.1.vol0+8.par2"`).
pub fn deduplicate_job_filename(raw_name: &str, used_lower: &mut HashSet<String>) -> String {
    let key = normalized_filename_key(raw_name);
    if used_lower.insert(key) {
        return raw_name.to_string();
    }

    let (dir_prefix, leaf) = split_dir_and_leaf(raw_name);
    let (stem, suffix) = split_dedup_stem_and_suffix(leaf);

    let mut counter = 1usize;
    loop {
        let candidate = format!("{dir_prefix}{stem}.{counter}{suffix}");
        let cand_key = normalized_filename_key(&candidate);
        if used_lower.insert(cand_key) {
            return candidate;
        }
        counter += 1;
    }
}

fn is_valid_dedup_counter(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('0')
        && s.bytes().all(|b| b.is_ascii_digit())
        && s.parse::<usize>().is_ok_and(|n| n >= 1)
}

/// Inverse of [`deduplicate_job_filename`]: if `filename` has a numeric dedup suffix
/// (e.g. `"x.1.bin"` -> `"x.bin"`, `"nr.part1.1.rar"` -> `"nr.part1.rar"`,
/// `"set.1.vol0+8.par2"` -> `"set.vol0+8.par2"`, `"foo.1"` -> `"foo"`),
/// return the unsuffixed base filename.
///
/// Preserves directory prefixes and rejects leading-zero or non-positive numbers so
/// split-archive extensions (`.001`, `.r01`, `.7z.001`), zero suffixes (`file.0.bin`),
/// and dotfiles (`.1`) are never stripped.
pub fn strip_dedup_filename_suffix(filename: &str) -> Option<String> {
    let (dir_prefix, leaf) = split_dir_and_leaf(filename);
    if leaf.is_empty() {
        return None;
    }
    let (stem, suffix) = split_dedup_stem_and_suffix(leaf);

    // 1. Standard case: `<base>.<N><suffix>` (e.g. `x.1.bin`, `nr.part1.1.rar`,
    //    `set.1.vol0+8.par2`, `archive.7z.1.001`, `.hidden.1.txt`).
    if let Some((base_stem, counter)) = stem.rsplit_once('.') {
        if !base_stem.is_empty() && is_valid_dedup_counter(counter) {
            return Some(format!("{dir_prefix}{base_stem}{suffix}"));
        }
    }

    // 2. Extensionless / dotfile case: `<base>.<N>` (e.g. `payload.1`, `.hidden.1`).
    //    `split_dedup_stem_and_suffix` splits these into `(base, ".<N>")`.
    if let Some(counter) = suffix.strip_prefix('.') {
        if !stem.is_empty() && is_valid_dedup_counter(counter) {
            return Some(format!("{dir_prefix}{stem}"));
        }
    }

    None
}

/// Canonical non-empty sorted & deduplicated set of normalized segment Message-IDs for a file.
///
/// Returns `None` when no non-empty Message-IDs are present so synthetic empty-segment fixtures
/// are never dropped as exact or subset duplicates.
pub(super) fn canonical_message_id_set<'a>(
    message_ids: impl IntoIterator<Item = &'a str>,
) -> Option<Vec<String>> {
    let mut ids: Vec<String> = message_ids
        .into_iter()
        .map(normalize_message_id)
        .filter(|id| !id.is_empty())
        .map(str::to_string)
        .collect();
    if ids.is_empty() {
        return None;
    }
    ids.sort_unstable();
    ids.dedup();
    Some(ids)
}

pub(super) fn nzb_file_message_id_set(file: &NzbFile) -> Option<Vec<String>> {
    canonical_message_id_set(file.segments.iter().map(|s| s.message_id.as_str()))
}

/// Returns `true` if every element of sorted, deduplicated slice `sub` appears in
/// sorted, deduplicated slice `sup` (`sub ⊆ sup`).
pub(super) fn is_sorted_subset(sub: &[String], sup: &[String]) -> bool {
    if sub.len() > sup.len() {
        return false;
    }
    if sub.is_empty() {
        return true;
    }
    let mut j = 0usize;
    if sub.len().saturating_mul(8) < sup.len() {
        for needle in sub {
            match sup[j..].binary_search(needle) {
                Ok(offset) => j += offset + 1,
                Err(_) => return false,
            }
        }
        return true;
    }
    for (i, needle) in sub.iter().enumerate() {
        let remaining_sub = sub.len() - i;
        while j < sup.len() && sup[j] < *needle {
            j += 1;
        }
        if sup.len() - j < remaining_sub || sup[j] != *needle {
            return false;
        }
        j += 1;
    }
    true
}

/// Return the original indices (in document order) of non-redundant `<file>` entries in `files`.
///
/// Because Usenet article `Message-ID`s are globally unique, if file `i`'s non-empty canonical
/// `Message-ID` set is a subset of file `j`'s (`set_i ⊆ set_j`), file `i` is guaranteed to be a
/// redundant exact or partial duplicate of file `j`:
/// - Strict subset (`set_i ⊂ set_j`): dropped regardless of document order (handles both
///   full-before-subset and subset-before-full indexer merge glitches).
/// - Exact duplicate (`set_i == set_j`): keeps the earliest occurrence (`j < i` dominates `i`).
/// - Files with no non-empty `Message-ID`s (`None`) are never dropped.
///
/// Runs in O(total_segments) for normal NZBs via an inverted `message_id -> file_indices` index:
/// if `set_i ⊆ set_j`, then `set_i[0] ∈ set_j`, so candidate supersets `j` need only be scanned
/// from `by_msg_id[&set_i[0]]`.
pub(super) fn select_non_redundant_nzb_file_indices(files: &[NzbFile]) -> Vec<usize> {
    let msg_sets: Vec<Option<Vec<String>>> = files.iter().map(nzb_file_message_id_set).collect();
    let total_ids: usize = msg_sets
        .iter()
        .map(|opt| opt.as_ref().map_or(0, Vec::len))
        .sum();
    let mut by_msg_id: HashMap<&str, Vec<usize>> = HashMap::with_capacity(total_ids);
    for (idx, set_opt) in msg_sets.iter().enumerate() {
        if let Some(set) = set_opt {
            for id in set {
                by_msg_id.entry(id.as_str()).or_default().push(idx);
            }
        }
    }

    let mut kept = Vec::with_capacity(files.len());
    for (i, set_opt) in msg_sets.iter().enumerate() {
        let Some(set_i) = set_opt.as_deref() else {
            kept.push(i);
            continue;
        };
        let Some(first_id) = set_i.first() else {
            kept.push(i);
            continue;
        };
        let redundant = by_msg_id.get(first_id.as_str()).is_some_and(|candidates| {
            candidates.iter().any(|&j| {
                if j == i {
                    return false;
                }
                let Some(set_j) = msg_sets[j].as_deref() else {
                    return false;
                };
                (set_j.len() > set_i.len() || (set_j.len() == set_i.len() && j < i))
                    && is_sorted_subset(set_i, set_j)
            })
        });
        if !redundant {
            kept.push(i);
        }
    }
    kept
}

/// Total declared bytes across the non-redundant `<file>` entries of `nzb`
/// (after dropping exact and strict-subset duplicate `<file>` entries).
pub fn nzb_deduplicated_declared_bytes(nzb: &NzbDocument) -> u64 {
    select_non_redundant_nzb_file_indices(&nzb.files)
        .into_iter()
        .fold(0u64, |acc, idx| {
            acc.saturating_add(nzb.files[idx].declared_bytes())
        })
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct InsertedNzbStats {
    pub kept_files: usize,
    pub dropped_duplicate_files: usize,
    pub kept_bytes: u64,
}

pub(super) fn insert_job_file_row(
    tx: &Transaction<'_>,
    nzo_id: &str,
    fidx: usize,
    file: &NzbFile,
    filename: &str,
) -> Result<()> {
    let groups_json = serde_json::to_string(&file.groups).unwrap_or_else(|_| "[]".into());
    let mut stmt = tx.prepare_cached(INSERT_JOB_FILE_SQL).map_err(db_err)?;
    stmt.execute(params![
        nzo_id,
        fidx as i64,
        filename,
        file.subject,
        file.poster,
        file.date,
        file.declared_bytes() as i64,
        groups_json,
        file.is_par2() as i32,
        file.is_par2_recovery_volume() as i32,
    ])
    .map_err(db_err)?;
    Ok(())
}

pub(super) fn insert_nzb_files_and_segments(
    tx: &Transaction<'_>,
    job: &JobRecord,
    nzb: &NzbDocument,
) -> Result<InsertedNzbStats> {
    let nzo_id = job.nzo_id.as_str();
    let mut file_stmt = tx.prepare_cached(INSERT_JOB_FILE_SQL).map_err(db_err)?;
    let mut seg_batch_stmt = tx
        .prepare_cached(insert_job_segments_batch_sql())
        .map_err(db_err)?;
    let mut seg1_stmt = tx.prepare_cached(INSERT_JOB_SEGMENT_SQL).map_err(db_err)?;
    let kept_indices = select_non_redundant_nzb_file_indices(&nzb.files);
    let mut used_lower: HashSet<String> = HashSet::with_capacity(kept_indices.len());
    let mut stats = InsertedNzbStats {
        kept_files: 0,
        dropped_duplicate_files: nzb.files.len().saturating_sub(kept_indices.len()),
        kept_bytes: 0,
    };

    for idx in kept_indices {
        let file = &nzb.files[idx];
        let fidx_i64 = stats.kept_files as i64;
        stats.kept_files += 1;
        let declared_bytes = file.declared_bytes();
        stats.kept_bytes = stats.kept_bytes.saturating_add(declared_bytes);

        let dedup_filename = deduplicate_job_filename(&file.filename, &mut used_lower);
        let groups_json = serde_json::to_string(&file.groups).unwrap_or_else(|_| "[]".into());
        file_stmt
            .execute(params![
                nzo_id,
                fidx_i64,
                dedup_filename,
                file.subject,
                file.poster,
                file.date,
                declared_bytes as i64,
                groups_json,
                file.is_par2() as i32,
                file.is_par2_recovery_volume() as i32,
            ])
            .map_err(db_err)?;

        // Imported jobs can already be terminal at insertion time, with no
        // subsequent status update to trigger journal reclamation.
        if job.status == JobStatus::Completed && job.published {
            continue;
        }
        let (chunks, remainder) = file.segments.as_chunks::<SEGMENT_INSERT_BATCH>();
        for c in chunks {
            use rusqlite::types::{ToSqlOutput, ValueRef};
            let iter = [
                ToSqlOutput::Borrowed(ValueRef::Text(nzo_id.as_bytes())),
                ToSqlOutput::Borrowed(ValueRef::Integer(fidx_i64)),
            ]
            .into_iter()
            .chain(c.iter().flat_map(|seg| {
                [
                    ToSqlOutput::Borrowed(ValueRef::Integer(seg.number as i64)),
                    ToSqlOutput::Borrowed(ValueRef::Text(seg.message_id.as_bytes())),
                    ToSqlOutput::Borrowed(ValueRef::Integer(seg.bytes as i64)),
                ]
            }));
            seg_batch_stmt
                .execute(rusqlite::params_from_iter(iter))
                .map_err(db_err)?;
        }
        for seg in remainder {
            seg1_stmt
                .execute(params![
                    nzo_id,
                    fidx_i64,
                    seg.number as i64,
                    seg.message_id,
                    seg.bytes as i64,
                ])
                .map_err(db_err)?;
        }
    }
    Ok(stats)
}

pub(super) fn persist_job_file_order(
    conn: &mut Connection,
    nzo_id: &str,
    order: &[usize],
) -> Result<()> {
    let tx = conn.transaction().map_err(db_err)?;
    {
        let mut stmt = tx
            .prepare_cached(
                "UPDATE job_files SET file_order = ?3 WHERE nzo_id = ?1 AND file_index = ?2",
            )
            .map_err(db_err)?;
        for (ord, &fidx) in order.iter().enumerate() {
            stmt.execute(params![nzo_id, fidx as i64, ord as i64])
                .map_err(db_err)?;
        }
    }
    tx.commit().map_err(db_err)?;
    Ok(())
}

pub(super) fn collect_par2_flag_updates(
    conn: &Connection,
    nzo_id: Option<&str>,
) -> Result<Vec<(String, i64, i32, i32)>> {
    let map_row = |r: &Row<'_>| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, i32>(3)? != 0,
            r.get::<_, i32>(4)? != 0,
        ))
    };
    let rows = match nzo_id {
        Some(id) => query_rows(
            conn,
            "SELECT nzo_id, file_index, filename, is_par2, is_par2_recovery
             FROM job_files WHERE nzo_id = ?1",
            params![id],
            map_row,
        )?,
        None => query_rows(
            conn,
            "SELECT nzo_id, file_index, filename, is_par2, is_par2_recovery
             FROM job_files",
            [],
            map_row,
        )?,
    };
    let mut updates = Vec::new();
    for (row_nzo, fidx, fname, cur_par2, cur_rec) in rows {
        let exp_par2 = crate::nzb::is_par2_filename(&fname);
        let exp_rec = crate::nzb::is_par2_recovery_filename(&fname);
        if exp_par2 != cur_par2 || exp_rec != cur_rec {
            updates.push((row_nzo, fidx, exp_par2 as i32, exp_rec as i32));
        }
    }
    Ok(updates)
}

pub(super) fn delete_clean_restart_rows(tx: &Transaction<'_>, nzo_id: &str) -> Result<()> {
    tx.execute(
        "DELETE FROM clean_restart_files WHERE nzo_id = ?1",
        params![nzo_id],
    )
    .map_err(db_err)?;
    tx.execute(
        "DELETE FROM clean_restart_par2 WHERE nzo_id = ?1",
        params![nzo_id],
    )
    .map_err(db_err)?;
    Ok(())
}

pub(super) fn run_sqlite_backup(src: &Connection, dst: &mut Connection) -> Result<()> {
    let backup = rusqlite::backup::Backup::new(src, dst).map_err(db_err)?;
    backup
        .run_to_completion(100, std::time::Duration::from_millis(5), None)
        .map_err(db_err)?;
    Ok(())
}

pub(super) fn resolve_safe_backup_dest(
    db_path: &Path,
    dest_path: &Path,
) -> Result<(PathBuf, PathBuf)> {
    if let Some(parent) = dest_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let parent = dest_path.parent().unwrap_or_else(|| Path::new("."));
    let fname = dest_path
        .file_name()
        .ok_or_else(|| NzbError::Storage("Backup destination must include a file name".into()))?;
    let canon_parent = std::fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
    let resolved_dest = canon_parent.join(fname);

    let canon_db = std::fs::canonicalize(db_path).unwrap_or_else(|_| db_path.to_path_buf());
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
    if let Some(db_parent) = canon_db.parent() {
        let secrets_dir = db_parent.join("secrets");
        if resolved_dest == secrets_dir || resolved_dest.starts_with(&secrets_dir) {
            return Err(NzbError::Storage(
                "Backup destination cannot overwrite the local secret store".into(),
            ));
        }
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

    Ok((resolved_dest, tmp_path))
}

pub(super) fn build_orphan_job_record(
    orphan: &Path,
    resolved: ResolvedOrphanMetadata,
    parsed: &crate::nzb::NzbParseReport,
    queue_order: i64,
) -> JobRecord {
    JobRecord {
        nzo_id: format!("NZBrush_nzo_{}", uuid::Uuid::new_v4().simple()),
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
        warnings: parsed.warnings.clone(),
        content_hash: parsed.document.content_hash.clone(),
        failure_url: None,
        work_dir: orphan.to_path_buf(),
        final_dir: None,
        queue_order,
        created_at: Timestamp::now().as_second(),
        completed_at: None,
        bytes_total: nzb_deduplicated_declared_bytes(&parsed.document),
        bytes_downloaded: 0,
        post_date: parsed.document.oldest_post_date(),
        retry_count: 0,
        pre_check_done: false,
        duplicate_of: None,
        published: false,
        stage_log: Vec::new(),
    }
}

#[derive(Debug, Clone)]
pub(super) struct ExistingSegmentInfo {
    pub(super) seg_number: u32,
    pub(super) message_id: String,
    pub(super) declared_bytes: u64,
    pub(super) state: SegmentState,
}

pub(super) fn normalize_message_id(id: &str) -> &str {
    id.trim().trim_matches(|c| c == '<' || c == '>').trim()
}

fn merge_unique_groups(existing: &[String], incoming: &[String]) -> (Vec<String>, bool) {
    let mut merged = existing.to_vec();
    let mut changed = false;
    for g in incoming.iter().map(|s| s.trim()).filter(|s| !s.is_empty()) {
        if !merged.iter().any(|eg| eg == g) {
            merged.push(g.to_string());
            changed = true;
        }
    }
    (merged, changed)
}

pub(super) fn upsert_file_segments(
    stmt: &mut rusqlite::CachedStatement<'_>,
    nzo_id: &str,
    fidx: usize,
    segments: &[crate::nzb::NzbSegment],
) -> Result<usize> {
    let mut changed = 0usize;
    for seg in segments {
        changed += stmt
            .execute(params![
                nzo_id,
                fidx as i64,
                seg.number as i64,
                seg.message_id,
                seg.bytes as i64,
            ])
            .map_err(db_err)?;
    }
    Ok(changed)
}

pub(super) fn pending_segment_infos(file: &NzbFile) -> Vec<ExistingSegmentInfo> {
    file.segments
        .iter()
        .map(|s| ExistingSegmentInfo {
            seg_number: s.number,
            message_id: s.message_id.clone(),
            declared_bytes: s.bytes,
            state: SegmentState::Pending,
        })
        .collect()
}

pub(super) fn is_same_source_compatible(
    existing_segs: &[ExistingSegmentInfo],
    file: &NzbFile,
) -> bool {
    if existing_segs.is_empty() || file.segments.is_empty() {
        return false;
    }
    let existing_by_num: HashMap<u32, &ExistingSegmentInfo> =
        existing_segs.iter().map(|es| (es.seg_number, es)).collect();
    let existing_by_id: HashMap<&str, &ExistingSegmentInfo> = existing_segs
        .iter()
        .filter_map(|es| {
            let norm = normalize_message_id(&es.message_id);
            (!norm.is_empty()).then_some((norm, es))
        })
        .collect();

    let mut new_by_num: HashMap<u32, (&str, u64)> = HashMap::with_capacity(file.segments.len());
    let mut has_overlap = false;
    let mut max_new_seg = 0u32;

    for seg in &file.segments {
        let norm_id = normalize_message_id(&seg.message_id);
        if let Some(&(prev_id, prev_bytes)) = new_by_num.get(&seg.number) {
            if prev_id != norm_id || prev_bytes != seg.bytes {
                return false;
            }
        } else {
            new_by_num.insert(seg.number, (norm_id, seg.bytes));
        }
        max_new_seg = max_new_seg.max(seg.number);

        if let Some(es) = (!norm_id.is_empty())
            .then(|| existing_by_id.get(norm_id))
            .flatten()
        {
            if es.seg_number != seg.number
                || (es.state == SegmentState::Verified && es.declared_bytes != seg.bytes)
            {
                return false;
            }
            has_overlap = true;
        }
        if let Some(es) = existing_by_num.get(&seg.number) {
            if es.state == SegmentState::Verified
                && (norm_id.is_empty()
                    || norm_id != normalize_message_id(&es.message_id)
                    || seg.bytes != es.declared_bytes)
            {
                return false;
            }
        }
    }

    if !has_overlap {
        return false;
    }

    // Reject re-segmented supplements that omit trailing existing segments while changing
    // declared byte sizes of earlier segment numbers (e.g. 3x128 -> 2x192).
    if existing_segs.iter().any(|es| es.seg_number > max_new_seg)
        && new_by_num.iter().any(|(&num, &(_, bytes))| {
            existing_by_num
                .get(&num)
                .is_some_and(|es| es.declared_bytes != bytes)
        })
    {
        return false;
    }
    true
}

pub(super) fn job_file_from_nzb(
    nzo_id: &str,
    file_index: usize,
    filename: String,
    file: &NzbFile,
    declared_bytes: u64,
) -> JobFileRecord {
    JobFileRecord {
        nzo_id: nzo_id.to_string(),
        file_index,
        filename,
        subject: file.subject.clone(),
        poster: file.poster.clone(),
        post_date: file.date,
        declared_bytes,
        actual_total_size: None,
        declared_crc32: None,
        groups: file.groups.clone(),
        is_par2: file.is_par2(),
        is_par2_recovery: file.is_par2_recovery_volume(),
        completed: false,
        deleted: false,
    }
}

pub(super) fn refresh_file_metadata_in_tx(
    tx: &Transaction<'_>,
    nzo_id: &str,
    ef: &mut JobFileRecord,
    file: &NzbFile,
    sum_and_reset_completed: Option<(i64, bool)>,
) -> Result<()> {
    let new_post_date = if file.date > 0 && (ef.post_date <= 0 || file.date > ef.post_date) {
        file.date
    } else {
        ef.post_date
    };
    let (merged_groups, groups_changed) = merge_unique_groups(&ef.groups, &file.groups);
    if let Some((sum_declared_bytes, reset_completed)) = sum_and_reset_completed {
        let groups_json = serde_json::to_string(&merged_groups).unwrap_or_else(|_| "[]".into());
        tx.execute(
            "UPDATE job_files
             SET post_date = ?3, groups_json = ?4, declared_bytes = ?5,
                 completed = CASE WHEN ?6 != 0 THEN 0 ELSE completed END
             WHERE nzo_id = ?1 AND file_index = ?2",
            params![
                nzo_id,
                ef.file_index as i64,
                new_post_date,
                groups_json,
                sum_declared_bytes,
                reset_completed as i32,
            ],
        )
        .map_err(db_err)?;
        ef.declared_bytes = sum_declared_bytes as u64;
        if reset_completed {
            ef.completed = false;
        }
    } else if new_post_date != ef.post_date || groups_changed {
        let groups_json = serde_json::to_string(&merged_groups).unwrap_or_else(|_| "[]".into());
        tx.execute(
            "UPDATE job_files SET post_date = ?3, groups_json = ?4
             WHERE nzo_id = ?1 AND file_index = ?2",
            params![nzo_id, ef.file_index as i64, new_post_date, groups_json],
        )
        .map_err(db_err)?;
    }
    ef.post_date = new_post_date;
    ef.groups = merged_groups;
    Ok(())
}
