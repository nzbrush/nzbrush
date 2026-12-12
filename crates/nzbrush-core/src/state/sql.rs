use super::*;
use crate::nzb::NzbFile;
use rusqlite::{Params, Row, Transaction};
use std::collections::HashSet;

pub(super) const JOB_SELECT_COLS: &str =
    "nzo_id, name, source_json, category, priority, pp_level, script, password,
     status, paused, fail_message, recovered_incomplete, recovered_files,
     recovered_segments, warnings_json, content_hash, failure_url, work_dir,
     final_dir, queue_order, created_at, completed_at, bytes_total,
     bytes_downloaded, post_date, retry_count, pre_check_done, duplicate_of,
     published, stage_log_json";

pub(super) const HISTORY_SELECT_COLS: &str =
    "nzo_id, name, nzb_name, category, pp, script, status, fail_message,
     bytes, storage, path, completed, download_time, postproc_time,
     archived, stage_log_json, retry_count, password, failure_url, content_hash";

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
    let mut stmt = conn.prepare_cached(sql).map_err(db_err)?;
    let rows = stmt.query_map(params, map).map_err(db_err)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(db_err)?);
    }
    Ok(out)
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
}

pub(super) fn row_to_history(r: &Row<'_>) -> rusqlite::Result<HistoryRecord> {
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
        server_name: r.get(0)?,
        bytes_total: r.get::<_, i64>(1)? as u64,
        bytes_day: r.get::<_, i64>(2)? as u64,
        bytes_week: r.get::<_, i64>(3)? as u64,
        bytes_month: r.get::<_, i64>(4)? as u64,
        articles_tried: r.get::<_, i64>(5)? as u64,
        articles_success: r.get::<_, i64>(6)? as u64,
        articles_failed: r.get::<_, i64>(7)? as u64,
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

pub(super) fn insert_job_row(conn: &Connection, job: &JobRecord, nzb_xml: &str) -> Result<()> {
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

const INSERT_JOB_SEGMENTS_16_SQL: &str = r#"
    INSERT INTO job_segments (
        nzo_id, file_index, seg_number, message_id, declared_bytes, state
    ) VALUES
        (?1, ?2, ?3, ?4, ?5, 'pending'),
        (?1, ?2, ?6, ?7, ?8, 'pending'),
        (?1, ?2, ?9, ?10, ?11, 'pending'),
        (?1, ?2, ?12, ?13, ?14, 'pending'),
        (?1, ?2, ?15, ?16, ?17, 'pending'),
        (?1, ?2, ?18, ?19, ?20, 'pending'),
        (?1, ?2, ?21, ?22, ?23, 'pending'),
        (?1, ?2, ?24, ?25, ?26, 'pending'),
        (?1, ?2, ?27, ?28, ?29, 'pending'),
        (?1, ?2, ?30, ?31, ?32, 'pending'),
        (?1, ?2, ?33, ?34, ?35, 'pending'),
        (?1, ?2, ?36, ?37, ?38, 'pending'),
        (?1, ?2, ?39, ?40, ?41, 'pending'),
        (?1, ?2, ?42, ?43, ?44, 'pending'),
        (?1, ?2, ?45, ?46, ?47, 'pending'),
        (?1, ?2, ?48, ?49, ?50, 'pending')
"#;

pub(crate) fn normalized_filename_key(name: &str) -> String {
    name.replace('\\', "/").to_lowercase()
}

/// Returns `true` for any archive, split-archive volume, or parity/checksum filename
/// (matched case-insensitively on its basename) whose bytes cannot safely be mixed
/// across incompatible releases.
pub(super) fn is_archive_or_split_member_filename(filename: &str) -> bool {
    let leaf = filename.rsplit(['/', '\\']).next().unwrap_or(filename);
    let Some((stem, ext)) = leaf.rsplit_once('.') else {
        return false;
    };
    if stem.is_empty() || ext.is_empty() {
        return false;
    }
    let ext = ext.to_ascii_lowercase();
    if matches!(
        ext.as_str(),
        "rar"
            | "rev"
            | "7z"
            | "zip"
            | "tar"
            | "tgz"
            | "tbz2"
            | "txz"
            | "gz"
            | "bz2"
            | "xz"
            | "lz4"
            | "zst"
            | "par2"
            | "par"
            | "sfv"
            | "md5"
            | "sha1"
            | "sha256"
    ) {
        return true;
    }
    let bytes = ext.as_bytes();
    if (3..=4).contains(&bytes.len()) && bytes.iter().all(u8::is_ascii_digit) {
        return true;
    }
    bytes.len() >= 3
        && (b'r'..=b'z').contains(&bytes[0])
        && bytes[1..].iter().all(u8::is_ascii_digit)
}

pub(super) fn should_skip_verified_retry_file(
    ef: &JobFileRecord,
    file: &NzbFile,
    new_nzb_name_counts: &HashMap<String, usize>,
) -> bool {
    let new_decl = file.declared_bytes();
    let ref_bytes = ef.declared_bytes.max(ef.actual_total_size.unwrap_or(0));
    ef.completed
        && new_nzb_name_counts
            .get(&normalized_filename_key(&file.filename))
            .copied()
            .unwrap_or(0)
            == 1
        && new_decl > 0
        && ref_bytes > 0
        && new_decl
            .abs_diff(ref_bytes)
            .checked_mul(10)
            .is_some_and(|d| d <= ref_bytes.max(new_decl))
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

    let (dir_prefix, leaf) = match raw_name.rfind(['/', '\\']) {
        Some(pos) => (&raw_name[..=pos], &raw_name[pos + 1..]),
        None => ("", raw_name),
    };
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
    let (dir_prefix, leaf) = match filename.rfind(['/', '\\']) {
        Some(pos) => (&filename[..=pos], &filename[pos + 1..]),
        None => ("", filename),
    };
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
    nzo_id: &str,
    nzb: &NzbDocument,
) -> Result<InsertedNzbStats> {
    let mut file_stmt = tx.prepare_cached(INSERT_JOB_FILE_SQL).map_err(db_err)?;
    let mut seg16_stmt = tx
        .prepare_cached(INSERT_JOB_SEGMENTS_16_SQL)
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

        let (chunks, remainder) = file.segments.as_chunks::<16>();
        for c in chunks {
            seg16_stmt
                .execute(params![
                    nzo_id,
                    fidx_i64,
                    c[0].number as i64,
                    c[0].message_id,
                    c[0].bytes as i64,
                    c[1].number as i64,
                    c[1].message_id,
                    c[1].bytes as i64,
                    c[2].number as i64,
                    c[2].message_id,
                    c[2].bytes as i64,
                    c[3].number as i64,
                    c[3].message_id,
                    c[3].bytes as i64,
                    c[4].number as i64,
                    c[4].message_id,
                    c[4].bytes as i64,
                    c[5].number as i64,
                    c[5].message_id,
                    c[5].bytes as i64,
                    c[6].number as i64,
                    c[6].message_id,
                    c[6].bytes as i64,
                    c[7].number as i64,
                    c[7].message_id,
                    c[7].bytes as i64,
                    c[8].number as i64,
                    c[8].message_id,
                    c[8].bytes as i64,
                    c[9].number as i64,
                    c[9].message_id,
                    c[9].bytes as i64,
                    c[10].number as i64,
                    c[10].message_id,
                    c[10].bytes as i64,
                    c[11].number as i64,
                    c[11].message_id,
                    c[11].bytes as i64,
                    c[12].number as i64,
                    c[12].message_id,
                    c[12].bytes as i64,
                    c[13].number as i64,
                    c[13].message_id,
                    c[13].bytes as i64,
                    c[14].number as i64,
                    c[14].message_id,
                    c[14].bytes as i64,
                    c[15].number as i64,
                    c[15].message_id,
                    c[15].bytes as i64,
                ])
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

fn read_file_magic(path: &Path) -> ([u8; 8], usize) {
    let Ok(mut f) = std::fs::File::open(path) else {
        return ([0u8; 8], 0);
    };
    let mut buf = [0u8; 8];
    let mut total = 0usize;
    while total < buf.len() {
        match std::io::Read::read(&mut f, &mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return ([0u8; 8], 0),
        }
    }
    (buf, total)
}

fn is_par2_magic(buf: &[u8]) -> bool {
    buf.len() >= 8 && &buf[..8] == b"PAR2\x00PKT"
}

fn is_archive_or_par2_magic(buf: &[u8]) -> bool {
    if buf.len() < 4 {
        return false;
    }
    if matches!(&buf[..4], b"PK\x03\x04" | b"PK\x05\x06" | b"PK\x07\x08") {
        return true;
    }
    if buf.len() >= 6 && buf[..6] == [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C] {
        return true;
    }
    if buf.len() >= 7 && &buf[..7] == b"Rar!\x1a\x07\x00" {
        return true;
    }
    buf.len() >= 8 && (&buf[..8] == b"Rar!\x1a\x07\x01\x00" || is_par2_magic(buf))
}

pub(super) fn file_has_archive_or_par2_magic(path: &Path) -> bool {
    let (buf, n) = read_file_magic(path);
    is_archive_or_par2_magic(&buf[..n])
}

pub(super) fn should_full_replace_archive_release(
    work_dir: &Path,
    existing_files: &[JobFileRecord],
    existing_segs_by_fidx: &HashMap<usize, Vec<ExistingSegmentInfo>>,
    existing_by_msg_id: &HashMap<&str, Vec<usize>>,
    new_nzb: &NzbDocument,
    kept_new_indices: &[usize],
) -> bool {
    if kept_new_indices.is_empty() {
        return false;
    }
    let active_existing: Vec<&JobFileRecord> =
        existing_files.iter().filter(|f| !f.deleted).collect();
    if active_existing.is_empty() {
        return false;
    }

    // 1. Zero shared Message-IDs across all kept files in the new NZB.
    for &idx in kept_new_indices {
        for seg in &new_nzb.files[idx].segments {
            let norm = normalize_message_id(&seg.message_id);
            if !norm.is_empty() && existing_by_msg_id.contains_key(norm) {
                return false;
            }
        }
    }

    // 2. New NZB must NOT be a PAR2-only supplement.
    if !kept_new_indices
        .iter()
        .any(|&idx| !new_nzb.files[idx].is_par2())
    {
        return false;
    }

    // 3. Release involves archive/split/PAR2 files (by filename or on-disk magic).
    let has_work_dir = !work_dir.as_os_str().is_empty();
    let existing_has_archive_or_par2 = active_existing.iter().any(|f| {
        f.is_par2
            || is_archive_or_split_member_filename(&f.filename)
            || (has_work_dir && file_has_archive_or_par2_magic(&work_dir.join(&f.filename)))
    });
    let new_has_archive_or_par2 = kept_new_indices.iter().any(|&idx| {
        let f = &new_nzb.files[idx];
        f.is_par2() || is_archive_or_split_member_filename(&f.filename)
    });
    if !existing_has_archive_or_par2 && !new_has_archive_or_par2 {
        return false;
    }

    // 4. Case-insensitive replacement match distinguishing full release replacement from
    //    a single-missing-volume additive supplement.
    let mut new_non_par2_keys: HashSet<String> = HashSet::new();
    let mut new_par2_keys: HashSet<String> = HashSet::new();
    for &idx in kept_new_indices {
        let f = &new_nzb.files[idx];
        let key = normalized_filename_key(&f.filename);
        if f.is_par2() {
            new_par2_keys.insert(key);
        } else {
            new_non_par2_keys.insert(key);
        }
    }

    let existing_is_par2: Vec<bool> = active_existing
        .iter()
        .map(|f| {
            f.is_par2
                || (has_work_dir && {
                    let (buf, n) = read_file_magic(&work_dir.join(&f.filename));
                    is_par2_magic(&buf[..n])
                })
        })
        .collect();

    let existing_non_par2: Vec<&JobFileRecord> = active_existing
        .iter()
        .enumerate()
        .filter(|(i, _)| !existing_is_par2[*i])
        .map(|(_, f)| *f)
        .collect();

    let is_completed_or_verified = |f: &JobFileRecord| -> bool {
        if f.completed {
            return true;
        }
        existing_segs_by_fidx
            .get(&f.file_index)
            .is_some_and(|segs| {
                !segs.is_empty() && segs.iter().all(|s| s.state == SegmentState::Verified)
            })
    };

    if existing_non_par2.iter().any(|f| {
        is_completed_or_verified(f)
            && new_non_par2_keys.contains(&normalized_filename_key(&f.filename))
    }) {
        return true;
    }

    if new_non_par2_keys.len() >= 2
        && existing_non_par2
            .iter()
            .any(|f| new_non_par2_keys.contains(&normalized_filename_key(&f.filename)))
    {
        return true;
    }

    if !existing_non_par2.is_empty()
        && existing_non_par2
            .iter()
            .all(|f| new_non_par2_keys.contains(&normalized_filename_key(&f.filename)))
    {
        return true;
    }

    active_existing.iter().enumerate().any(|(i, f)| {
        existing_is_par2[i] && new_par2_keys.contains(&normalized_filename_key(&f.filename))
    })
}

pub(super) fn replace_job_files_for_retry_in_tx(
    tx: &Transaction<'_>,
    nzo_id: &str,
    existing_files: &[JobFileRecord],
    new_nzb: &NzbDocument,
    kept_new_indices: &[usize],
) -> Result<(usize, Vec<String>)> {
    let mut replaced_filenames: Vec<String> = Vec::new();
    for f in existing_files {
        if !f.deleted && !replaced_filenames.contains(&f.filename) {
            replaced_filenames.push(f.filename.clone());
        }
    }

    tx.execute(
        "DELETE FROM job_segments WHERE nzo_id = ?1",
        params![nzo_id],
    )
    .map_err(db_err)?;
    tx.execute("DELETE FROM job_files WHERE nzo_id = ?1", params![nzo_id])
        .map_err(db_err)?;
    delete_clean_restart_rows(tx, nzo_id)?;
    tx.execute(
        "DELETE FROM postproc_checkpoints WHERE nzo_id = ?1",
        params![nzo_id],
    )
    .map_err(db_err)?;

    let mut upsert_seg_stmt = tx
        .prepare_cached(
            "INSERT INTO job_segments (
                nzo_id, file_index, seg_number, message_id, declared_bytes, state
             ) VALUES (?1, ?2, ?3, ?4, ?5, 'pending')
             ON CONFLICT(nzo_id, file_index, seg_number) DO UPDATE SET
                message_id = excluded.message_id,
                declared_bytes = excluded.declared_bytes,
                state = 'pending',
                attempts = 0",
        )
        .map_err(db_err)?;

    let mut fresh_used_lower: HashSet<String> = HashSet::with_capacity(kept_new_indices.len());
    let mut added_segments = 0usize;
    for (new_fidx, &idx) in kept_new_indices.iter().enumerate() {
        let file = &new_nzb.files[idx];
        let final_name = deduplicate_job_filename(&file.filename, &mut fresh_used_lower);
        insert_job_file_row(tx, nzo_id, new_fidx, file, &final_name)?;
        added_segments +=
            upsert_file_segments(&mut upsert_seg_stmt, nzo_id, new_fidx, &file.segments)?;
    }

    if !new_nzb.content_hash.is_empty() {
        tx.execute(
            "UPDATE jobs SET content_hash = ?2 WHERE nzo_id = ?1",
            params![nzo_id, new_nzb.content_hash],
        )
        .map_err(db_err)?;
    }

    Ok((added_segments, replaced_filenames))
}
