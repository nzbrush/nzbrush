use super::pickle::{decode_pickle, NodeId, PickleArena};
use crate::config::{PostProcessLevel, Priority};
use crate::error::Result;
use crate::nzb::{parse_nzb, NzbDocument};
use crate::state::{HistoryRecord, JobRecord, JobSource, JobStatus, StateStore};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

/// Supports raw `Vec<HistoryRecord>`, `{"slots": [...]}`, and `{"history": {"slots": [...]}}`.
pub fn import_legacy_history_json(store: &StateStore, json_text: &str) -> Result<usize> {
    let val: serde_json::Value = serde_json::from_str(json_text)
        .map_err(|e| crate::error::NzbError::Parse(format!("Invalid history JSON: {e}")))?;

    let items: &[serde_json::Value] = if let Some(arr) = val.as_array() {
        arr.as_slice()
    } else if let Some(arr) = val
        .get("history")
        .and_then(|h| h.get("slots"))
        .and_then(|s| s.as_array())
    {
        arr.as_slice()
    } else if let Some(arr) = val.get("slots").and_then(|s| s.as_array()) {
        arr.as_slice()
    } else {
        return Err(crate::error::NzbError::Parse(
            "History JSON must be an array or object with 'slots' / 'history.slots'".into(),
        ));
    };

    let mut count = 0usize;
    for item in items {
        let rec = if let Ok(exact) = serde_json::from_value::<HistoryRecord>(item.clone()) {
            exact
        } else {
            let nzo_id = item
                .get("nzo_id")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(String::from)
                .unwrap_or_else(|| format!("migrated_nzo_{count}"));
            let name = item
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("unnamed")
                .to_string();
            let storage = item
                .get("storage")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let path = item
                .get("path")
                .and_then(|v| v.as_str())
                .map(String::from)
                .unwrap_or_else(|| storage.clone());
            HistoryRecord {
                nzo_id,
                nzb_name: item
                    .get("nzb_name")
                    .and_then(|v| v.as_str())
                    .map(String::from)
                    .unwrap_or_else(|| format!("{name}.nzb")),
                name,
                category: item
                    .get("category")
                    .and_then(|v| v.as_str())
                    .unwrap_or("*")
                    .to_string(),
                pp: item
                    .get("pp")
                    .and_then(|v| v.as_str())
                    .unwrap_or("D")
                    .to_string(),
                script: item
                    .get("script")
                    .and_then(|v| v.as_str())
                    .unwrap_or("None")
                    .to_string(),
                status: item
                    .get("status")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Completed")
                    .to_string(),
                fail_message: item
                    .get("fail_message")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                bytes: item.get("bytes").and_then(|v| v.as_u64()).unwrap_or(0),
                storage,
                path,
                completed: item.get("completed").and_then(|v| v.as_i64()).unwrap_or(0),
                download_time: item
                    .get("download_time")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0),
                postproc_time: item
                    .get("postproc_time")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0),
                archived: item
                    .get("archived")
                    .or_else(|| item.get("archive"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
                stage_log: item
                    .get("stage_log")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default(),
                retry_count: item
                    .get("retry_count")
                    .or_else(|| item.get("retry"))
                    .and_then(|v| v.as_u64())
                    .map(|n| n as u32)
                    .unwrap_or(0),
                password: item
                    .get("password")
                    .and_then(|v| v.as_str())
                    .map(String::from),
                failure_url: item
                    .get("failure_url")
                    .and_then(|v| v.as_str())
                    .map(String::from),
                content_hash: item
                    .get("content_hash")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                perf_telemetry: item
                    .get("perf_telemetry")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok()),
            }
        };
        store.upsert_history(&rec)?;
        count += 1;
    }
    Ok(count)
}

/// Import active/paused queue JSON (`{"queue": {"slots": [...]}}` or array) and migrate any
/// matching `.nzb` / `.nzb.gz` (including nested `__ADMIN__/*.nzb.gz`) + partial downloaded files
/// from `legacy_download_dir` into NZBrush `work_dir`s.
///
/// Any slot whose NZB cannot be located or contains 0 files is skipped (with a warning) rather than
/// inserting a hollow job that could falsely complete with 0 files.
pub fn import_legacy_queue_json(
    store: &StateStore,
    download_dir: &Path,
    json_text: &str,
    legacy_download_dir: Option<&Path>,
) -> Result<usize> {
    let (count, _files, _warnings) =
        import_legacy_queue_json_detailed(store, download_dir, json_text, legacy_download_dir)?;
    Ok(count)
}

/// Detailed variant of `import_legacy_queue_json` returning `(imported_jobs, imported_files, warnings)`.
pub fn import_legacy_queue_json_detailed(
    store: &StateStore,
    download_dir: &Path,
    json_text: &str,
    legacy_download_dir: Option<&Path>,
) -> Result<(usize, usize, Vec<String>)> {
    let val: serde_json::Value = serde_json::from_str(json_text)
        .map_err(|e| crate::error::NzbError::Parse(format!("Invalid queue JSON: {e}")))?;

    let items: &[serde_json::Value] = if let Some(arr) = val.as_array() {
        arr.as_slice()
    } else if let Some(arr) = val
        .get("queue")
        .and_then(|q| q.get("slots"))
        .and_then(|s| s.as_array())
    {
        arr.as_slice()
    } else if let Some(arr) = val.get("slots").and_then(|s| s.as_array()) {
        arr.as_slice()
    } else {
        return Err(crate::error::NzbError::Parse(
            "Queue JSON must be an array or object with 'slots' / 'queue.slots'".into(),
        ));
    };

    std::fs::create_dir_all(download_dir)?;
    let mut count = 0usize;
    let mut total_files = 0usize;
    let mut warnings = Vec::new();

    for (idx, item) in items.iter().enumerate() {
        let nzo_id = item
            .get("nzo_id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(|| format!("migrated_q_{idx}"));
        let name = item
            .get("filename")
            .or_else(|| item.get("name"))
            .and_then(|v| v.as_str())
            .unwrap_or("migrated_job")
            .to_string();
        let category = item
            .get("cat")
            .or_else(|| item.get("category"))
            .and_then(|v| v.as_str())
            .unwrap_or("*")
            .to_string();
        let status_opt = item.get("status").and_then(|v| v.as_str());
        let priority = parse_json_priority(item.get("priority")).unwrap_or(Priority::Normal);
        let pp_level = parse_json_pp(item.get("pp").or_else(|| item.get("unpackopts")))
            .unwrap_or(PostProcessLevel::Delete);
        let script = item
            .get("script")
            .and_then(|v| v.as_str())
            .unwrap_or("None")
            .to_string();
        let password = item
            .get("password")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(String::from);

        let candidate_dir = find_legacy_job_dir(item, &nzo_id, &name, legacy_download_dir);
        let parsed_doc = candidate_dir.as_deref().and_then(locate_legacy_nzb_in_dir);

        let Some(nzb) = parsed_doc.filter(|d| !d.files.is_empty()) else {
            warnings.push(format!(
                "Skipped queue item '{}' ({}): no valid .nzb or .nzb.gz found in legacy incomplete directory",
                name, nzo_id
            ));
            continue;
        };

        let legacy_progress = candidate_dir.as_deref().and_then(load_legacy_job_progress);

        let status_str = status_opt
            .or_else(|| legacy_progress.as_ref().and_then(|p| p.status.as_deref()))
            .unwrap_or("Paused");
        let paused = status_str.eq_ignore_ascii_case("paused");

        let work_dir = download_dir.join(&nzo_id);
        std::fs::create_dir_all(&work_dir)?;

        // Copy partial downloaded data files (excluding __ADMIN__ metadata and raw .nzb/.nzb.gz files)
        if let Some(ref cdir) = candidate_dir {
            if let Ok(rd) = std::fs::read_dir(cdir) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    if p.is_file() {
                        let lower = entry.file_name().to_string_lossy().to_ascii_lowercase();
                        if lower.ends_with(".nzb") || lower.ends_with(".nzb.gz") {
                            continue;
                        }
                        let dst = work_dir.join(entry.file_name());
                        let _ = std::fs::copy(&p, &dst);
                    }
                }
            }
        }

        let declared_bytes = item
            .get("bytes")
            .and_then(|v| v.as_u64())
            .filter(|&b| b > 0)
            .unwrap_or_else(|| nzb.total_declared_bytes());
        let order = store.next_queue_order()?;
        let mut job = JobRecord {
            nzo_id: nzo_id.clone(),
            name: name.clone(),
            source: JobSource {
                kind: "migrated".into(),
                origin: "legacy_queue_json".into(),
                original_filename: Some(format!("{name}.nzb")),
            },
            category,
            priority,
            pp_level,
            script,
            password,
            status: if paused {
                JobStatus::Paused
            } else {
                JobStatus::Queued
            },
            paused,
            fail_message: String::new(),
            recovered_incomplete: false,
            recovered_files: 0,
            recovered_segments: 0,
            warnings: Vec::new(),
            content_hash: nzb.content_hash.clone(),
            failure_url: None,
            work_dir: work_dir.clone(),
            final_dir: None,
            queue_order: order,
            created_at: jiff::Timestamp::now().as_second(),
            completed_at: None,
            bytes_total: declared_bytes,
            bytes_downloaded: 0,
            post_date: nzb.oldest_post_date(),
            retry_count: 0,
            pre_check_done: false,
            duplicate_of: None,
            published: false,
            stage_log: Vec::new(),
        };
        total_files += nzb.files.len();
        store.insert_job(&job, &nzb)?;

        if let Some(ref progress) = legacy_progress {
            let inherited_bytes =
                reconcile_migrated_job_progress(store, &job.nzo_id, &work_dir, &nzb, progress)?;
            if inherited_bytes > 0 {
                job.bytes_downloaded = inherited_bytes.min(job.bytes_total);
                store.update_job(&job)?;
            }
        }
        count += 1;
    }

    Ok((count, total_files, warnings))
}

fn find_legacy_job_dir(
    item: &serde_json::Value,
    nzo_id: &str,
    name: &str,
    legacy_download_dir: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(storage) = item
        .get("storage")
        .or_else(|| item.get("work_dir"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        let p = PathBuf::from(storage);
        if p.is_dir() {
            return Some(p);
        }
    }
    let leg_root = legacy_download_dir?;
    if !leg_root.is_dir() {
        return None;
    }
    let sanitized = crate::nzb::sanitize_filename(name);
    for cand in [
        leg_root.join(nzo_id),
        leg_root.join(name),
        leg_root.join(&sanitized),
    ] {
        if cand.is_dir() {
            return Some(cand);
        }
    }
    // Case-insensitive directory fallback inside legacy_download_dir
    if let Ok(rd) = std::fs::read_dir(leg_root) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                let dname = entry.file_name().to_string_lossy().into_owned();
                if dname.eq_ignore_ascii_case(nzo_id)
                    || dname.eq_ignore_ascii_case(name)
                    || dname.eq_ignore_ascii_case(&sanitized)
                {
                    return Some(p);
                }
            }
        }
    }
    None
}

fn locate_legacy_nzb_in_dir(job_dir: &Path) -> Option<NzbDocument> {
    // 1. Check nested `__ADMIN__` subdirectory first (standard legacy layout: `<job>/__ADMIN__/*.nzb.gz`)
    if let Ok(rd) = std::fs::read_dir(job_dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir()
                && entry
                    .file_name()
                    .to_string_lossy()
                    .eq_ignore_ascii_case("__admin__")
            {
                if let Some(doc) = find_and_parse_nzb_in_flat_dir(&p) {
                    return Some(doc);
                }
            }
        }
    }
    // 2. Fallback to top-level `.nzb.gz` or `.nzb` directly in `<job_dir>`
    find_and_parse_nzb_in_flat_dir(job_dir)
}

fn find_and_parse_nzb_in_flat_dir(dir: &Path) -> Option<NzbDocument> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    let rd = std::fs::read_dir(dir).ok()?;
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_file() {
            let lower = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if lower.ends_with(".nzb.gz") || lower.ends_with(".nzb") {
                candidates.push(p);
            }
        }
    }
    candidates.sort();
    for p in candidates {
        let lower = p
            .file_name()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        let raw = match std::fs::read(&p) {
            Ok(b) => b,
            Err(_) => continue,
        };
        let xml_bytes = if lower.ends_with(".nzb.gz") {
            let gz = flate2::read::GzDecoder::new(raw.as_slice());
            match crate::nzb::read_bounded_nzb_stream(gz, crate::nzb::MAX_NZB_DECOMPRESSED_BYTES) {
                Ok(out) => out,
                Err(_) => continue,
            }
        } else {
            raw
        };
        if let Ok(rep) = parse_nzb(&xml_bytes, true) {
            if !rep.document.files.is_empty() {
                return Some(rep.document);
            }
        }
    }
    None
}

fn parse_json_priority(val: Option<&serde_json::Value>) -> Option<Priority> {
    let v = val?;
    if let Some(n) = v.as_i64() {
        return Priority::from_i32(n as i32);
    }
    let s = v.as_str()?.trim();
    if let Ok(n) = s.parse::<i32>() {
        return Priority::from_i32(n);
    }
    match s.to_ascii_lowercase().as_str() {
        "force" => Some(Priority::Force),
        "high" => Some(Priority::High),
        "normal" => Some(Priority::Normal),
        "low" => Some(Priority::Low),
        "paused" => Some(Priority::Paused),
        "duplicate" => Some(Priority::Duplicate),
        "stop" => Some(Priority::Stop),
        _ => None,
    }
}

fn parse_json_pp(val: Option<&serde_json::Value>) -> Option<PostProcessLevel> {
    let v = val?;
    if let Some(n) = v.as_i64() {
        return PostProcessLevel::from_i32(n as i32);
    }
    let s = v.as_str()?.trim();
    if let Ok(n) = s.parse::<i32>() {
        return PostProcessLevel::from_i32(n);
    }
    match s.to_ascii_uppercase().as_str() {
        "D" | "DELETE" => Some(PostProcessLevel::Delete),
        "U" | "UNPACK" => Some(PostProcessLevel::Unpack),
        "R" | "REPAIR" => Some(PostProcessLevel::Repair),
        "-" | "DOWNLOAD" | "NONE" => Some(PostProcessLevel::Download),
        _ => None,
    }
}

fn normalize_mid(mid: &str) -> &str {
    mid.trim().trim_matches(|c| c == '<' || c == '>')
}

// ---------------------------------------------------------------------------
// Self-contained pure-Rust Python Pickle (protocols 2–5) value reader
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct LegacyArticleProgress {
    message_id: String,
    decoded: bool,
    on_disk: bool,
    failed: bool,
    data_begin: Option<u64>,
    data_size: Option<u64>,
    crc32: Option<u32>,
}

#[derive(Debug, Default)]
struct LegacyFileProgress {
    filename: String,
    file_size: Option<u64>,
    bytes: Option<u64>,
    decodetable: Vec<LegacyArticleProgress>,
    articles: Vec<LegacyArticleProgress>,
}

#[derive(Debug, Default)]
struct LegacyJobProgress {
    #[allow(dead_code)]
    bytes_downloaded: Option<u64>,
    status: Option<String>,
    first_articles: HashSet<String>,
    files: Vec<LegacyFileProgress>,
    finished_files: Vec<LegacyFileProgress>,
}

fn find_legacy_admin_file(job_dir: &Path, suffix: &str) -> Option<PathBuf> {
    let admin_dir = std::fs::read_dir(job_dir).ok()?.flatten().find_map(|e| {
        let p = e.path();
        if p.is_dir()
            && e.file_name()
                .to_string_lossy()
                .eq_ignore_ascii_case("__admin__")
        {
            Some(p)
        } else {
            None
        }
    })?;
    let suffix_lower = suffix.to_ascii_lowercase();
    let mut matches: Vec<PathBuf> = std::fs::read_dir(admin_dir)
        .ok()?
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            if p.is_file()
                && e.file_name()
                    .to_string_lossy()
                    .to_ascii_lowercase()
                    .ends_with(&suffix_lower)
            {
                Some(p)
            } else {
                None
            }
        })
        .collect();
    matches.sort();
    matches.into_iter().next()
}

fn extract_article_progress(arena: &PickleArena, id: NodeId) -> Option<LegacyArticleProgress> {
    let mid_raw = arena.field(id, "article").and_then(|v| arena.as_str(v))?;
    let message_id = normalize_mid(mid_raw).to_string();
    if message_id.is_empty() {
        return None;
    }
    let decoded = arena
        .field(id, "decoded")
        .and_then(|v| arena.as_bool(v))
        .unwrap_or(false);
    let on_disk = arena
        .field(id, "on_disk")
        .and_then(|v| arena.as_bool(v))
        .unwrap_or(false);
    let failed = arena
        .field(id, "failed")
        .and_then(|v| arena.as_bool(v))
        .unwrap_or(false);
    let data_begin = arena.field(id, "data_begin").and_then(|v| arena.as_u64(v));
    let data_size = arena
        .field(id, "data_size")
        .and_then(|v| arena.as_u64(v))
        .or_else(|| {
            arena
                .field(id, "decoded_size")
                .and_then(|v| arena.as_u64(v))
        });
    let crc32 = arena.field(id, "crc32").and_then(|v| arena.as_u32(v));

    Some(LegacyArticleProgress {
        message_id,
        decoded,
        on_disk,
        failed,
        data_begin,
        data_size,
        crc32,
    })
}

fn extract_file_progress(arena: &PickleArena, id: NodeId) -> Option<LegacyFileProgress> {
    let filename = arena
        .field(id, "filename")
        .and_then(|v| arena.as_str(v))
        .unwrap_or("")
        .to_string();
    let file_size = arena.field(id, "file_size").and_then(|v| arena.as_u64(v));
    let bytes = arena.field(id, "bytes").and_then(|v| arena.as_u64(v));
    let decodetable: Vec<LegacyArticleProgress> = arena
        .field(id, "decodetable")
        .map(|cid| {
            arena
                .collection_items(cid)
                .into_iter()
                .filter_map(|aid| extract_article_progress(arena, aid))
                .collect()
        })
        .unwrap_or_default();
    let articles: Vec<LegacyArticleProgress> = arena
        .field(id, "articles")
        .map(|cid| {
            arena
                .collection_items(cid)
                .into_iter()
                .filter_map(|aid| extract_article_progress(arena, aid))
                .collect()
        })
        .unwrap_or_default();

    if filename.is_empty() && decodetable.is_empty() && articles.is_empty() {
        return None;
    }

    Some(LegacyFileProgress {
        filename,
        file_size,
        bytes,
        decodetable,
        articles,
    })
}

fn load_legacy_job_progress(job_dir: &Path) -> Option<LegacyJobProgress> {
    let data_path = find_legacy_admin_file(job_dir, "_nzo_data")?;
    let raw = std::fs::read(data_path).ok()?;
    let (arena, root) = decode_pickle(&raw)?;

    let bytes_downloaded = arena
        .field(root, "bytes_downloaded")
        .and_then(|v| arena.as_u64(v));
    let status = arena
        .field(root, "status")
        .and_then(|v| arena.as_str(v))
        .map(String::from);

    let mut first_articles = HashSet::new();
    if let Some(fa_id) = arena.field(root, "first_articles") {
        for item_id in arena.collection_items(fa_id) {
            if let Some(art) = extract_article_progress(&arena, item_id) {
                first_articles.insert(art.message_id);
            } else if let Some(s) = arena.as_str(item_id) {
                let norm = normalize_mid(s);
                if !norm.is_empty() {
                    first_articles.insert(norm.to_string());
                }
            }
        }
    }

    let files = arena
        .field(root, "files")
        .map(|cid| {
            arena
                .collection_items(cid)
                .into_iter()
                .filter_map(|fid| extract_file_progress(&arena, fid))
                .collect()
        })
        .unwrap_or_default();

    let finished_files = arena
        .field(root, "finished_files")
        .map(|cid| {
            arena
                .collection_items(cid)
                .into_iter()
                .filter_map(|fid| extract_file_progress(&arena, fid))
                .collect()
        })
        .unwrap_or_default();

    Some(LegacyJobProgress {
        bytes_downloaded,
        status,
        first_articles,
        files,
        finished_files,
    })
}

fn match_legacy_file<'a>(
    candidates: &'a [LegacyFileProgress],
    nzb_filename: &str,
    nzb_mids: &HashSet<&str>,
) -> Option<&'a LegacyFileProgress> {
    let nzb_sanitized = crate::nzb::sanitize_filename(nzb_filename);
    // 1. Exact or case-insensitive filename match
    if let Some(f) = candidates.iter().find(|lf| {
        !lf.filename.is_empty()
            && (lf.filename == nzb_filename
                || lf.filename.eq_ignore_ascii_case(nzb_filename)
                || crate::nzb::sanitize_filename(&lf.filename).eq_ignore_ascii_case(&nzb_sanitized))
    }) {
        return Some(f);
    }
    // 2. Fallback: match by overlapping article message-id
    candidates.iter().find(|lf| {
        lf.decodetable
            .iter()
            .chain(lf.articles.iter())
            .any(|a| nzb_mids.contains(a.message_id.as_str()))
    })
}

fn read_disk_chunk_crc32(file: &mut std::fs::File, offset: u64, len: u64) -> Option<u32> {
    let len_usize = usize::try_from(len).ok()?;
    file.seek(SeekFrom::Start(offset)).ok()?;
    let mut hasher = crc32fast::Hasher::new();
    let mut remaining = len_usize;
    let mut buf = [0u8; 64 * 1024];
    while remaining > 0 {
        let take = remaining.min(buf.len());
        file.read_exact(&mut buf[..take]).ok()?;
        hasher.update(&buf[..take]);
        remaining -= take;
    }
    Some(hasher.finalize())
}

fn mark_finished_file_from_disk(
    store: &StateStore,
    nzo_id: &str,
    file_index: usize,
    nzb_file: &crate::nzb::NzbFile,
    disk_path: &Path,
    disk_len: u64,
    lf: &LegacyFileProgress,
) -> Result<bool> {
    if disk_len == 0 || nzb_file.segments.is_empty() {
        return Ok(false);
    }
    // If `file_size` is explicitly recorded on the finished entry, on-disk length must match.
    if let Some(expected_fs) = lf.file_size.filter(|&s| s > 0) {
        if disk_len != expected_fs {
            return Ok(false);
        }
    }
    let Ok(mut disk_file) = std::fs::File::open(disk_path) else {
        return Ok(false);
    };

    // When `decodetable` is present, verify every segment against recorded offsets and on-disk CRC32s.
    // Never fall back to fabricating offsets if decodetable verification fails.
    if !lf.decodetable.is_empty() {
        let dt_map: HashMap<&str, &LegacyArticleProgress> = lf
            .decodetable
            .iter()
            .map(|a| (a.message_id.as_str(), a))
            .collect();
        let mut exact_records = Vec::with_capacity(nzb_file.segments.len());
        let mut all_valid = true;
        for seg in &nzb_file.segments {
            let mid = normalize_mid(&seg.message_id);
            match dt_map.get(mid) {
                Some(art)
                    if !art.failed
                        && (art.on_disk || art.decoded)
                        && art.data_begin.is_some()
                        && art.data_size.is_some() =>
                {
                    let off = art.data_begin.unwrap();
                    let len = art.data_size.unwrap();
                    if off.saturating_add(len) > disk_len {
                        all_valid = false;
                        break;
                    }
                    let Some(actual_crc) = read_disk_chunk_crc32(&mut disk_file, off, len) else {
                        all_valid = false;
                        break;
                    };
                    if let Some(expected_crc) = art.crc32 {
                        if actual_crc != expected_crc {
                            all_valid = false;
                            break;
                        }
                    } else if !art.on_disk {
                        all_valid = false;
                        break;
                    }
                    exact_records.push((seg.number, off, len, actual_crc));
                }
                _ => {
                    all_valid = false;
                    break;
                }
            }
        }
        if all_valid && exact_records.len() == nzb_file.segments.len() {
            for (seg_num, off, len, crc) in exact_records {
                store.mark_segment_verified(nzo_id, file_index, seg_num, off, len, crc)?;
            }
            store.update_job_file_meta(nzo_id, file_index, Some(disk_len), None, true)?;
            return Ok(true);
        }
        return Ok(false);
    }

    // Finished entry has no `decodetable`: require an explicit matching size (`file_size` or `bytes`)
    // before trusting the on-disk file.
    let expected_size = lf
        .file_size
        .filter(|&s| s > 0)
        .or_else(|| lf.bytes.filter(|&b| b > 0));
    if expected_size != Some(disk_len) {
        return Ok(false);
    }

    // Partition [0, disk_len) contiguously across the NZB segments and compute real on-disk CRC32s
    let total_segs = nzb_file.segments.len() as u64;
    let base_chunk = disk_len / total_segs;
    let mut cursor = 0u64;
    for (idx, seg) in nzb_file.segments.iter().enumerate() {
        let len = if idx + 1 == nzb_file.segments.len() {
            disk_len.saturating_sub(cursor)
        } else {
            base_chunk
        };
        let Some(crc) = read_disk_chunk_crc32(&mut disk_file, cursor, len) else {
            return Ok(false);
        };
        store.mark_segment_verified(nzo_id, file_index, seg.number, cursor, len, crc)?;
        cursor = cursor.saturating_add(len);
    }
    store.update_job_file_meta(nzo_id, file_index, Some(disk_len), None, true)?;
    Ok(true)
}

/// Reconcile legacy job progress metadata and copied partial files against freshly inserted
/// SQLite `job_files` / `job_segments`, returning total verified declared bytes.
fn reconcile_migrated_job_progress(
    store: &StateStore,
    nzo_id: &str,
    work_dir: &Path,
    nzb: &NzbDocument,
    progress: &LegacyJobProgress,
) -> Result<u64> {
    let mut total_verified_bytes = 0u64;

    for (fidx, nzb_file) in nzb.files.iter().enumerate() {
        let nzb_mids: HashSet<&str> = nzb_file
            .segments
            .iter()
            .map(|s| normalize_mid(&s.message_id))
            .collect();

        let matched_active = match_legacy_file(&progress.files, &nzb_file.filename, &nzb_mids);
        let matched_finished =
            match_legacy_file(&progress.finished_files, &nzb_file.filename, &nzb_mids);

        // Locate copied payload file on disk, normalizing filename to match NZB entry if needed
        let mut disk_path = work_dir.join(&nzb_file.filename);
        if !disk_path.is_file() {
            if let Some(lf) = matched_active.or(matched_finished) {
                if !lf.filename.is_empty() {
                    let alt = work_dir.join(&lf.filename);
                    if alt.is_file() && std::fs::rename(&alt, &disk_path).is_err() {
                        disk_path = alt;
                    }
                }
            }
        }
        let disk_len = std::fs::metadata(&disk_path)
            .ok()
            .filter(|m| m.is_file())
            .map(|m| m.len())
            .unwrap_or(0);

        // Case A: File is NOT in active `files`. Only trust on-disk bytes if explicitly confirmed
        // in `finished_files` with matching size and (when present) verified decodetable CRCs.
        if matched_active.is_none() {
            if let Some(lf_finished) = matched_finished {
                if disk_len > 0
                    && mark_finished_file_from_disk(
                        store,
                        nzo_id,
                        fidx,
                        nzb_file,
                        &disk_path,
                        disk_len,
                        lf_finished,
                    )?
                {
                    total_verified_bytes += nzb_file.declared_bytes();
                }
            }
            continue;
        }

        // Case B: File IS in active `files`. Only verify segments backed by explicit `decodetable`
        // offsets and matching on-disk bytes; leave untracked or corrupted segments `Pending`.
        let lfile = matched_active.unwrap();
        let first_seg_unstarted = nzb_file
            .segments
            .first()
            .map(|s| {
                progress
                    .first_articles
                    .contains(normalize_mid(&s.message_id))
            })
            .unwrap_or(false);
        if first_seg_unstarted || disk_len == 0 || lfile.decodetable.is_empty() {
            continue;
        }

        let mut dt_by_mid: HashMap<&str, &LegacyArticleProgress> = HashMap::new();
        for art in &lfile.decodetable {
            dt_by_mid.insert(art.message_id.as_str(), art);
        }

        let Ok(mut disk_file) = std::fs::File::open(&disk_path) else {
            continue;
        };
        let mut verified_segs = 0usize;
        let mut file_verified_bytes = 0u64;

        for seg in &nzb_file.segments {
            let mid = normalize_mid(&seg.message_id);
            let Some(art) = dt_by_mid
                .get(mid)
                .copied()
                .filter(|a| (a.on_disk || a.decoded) && !a.failed)
            else {
                continue;
            };
            let (Some(begin), Some(size)) = (art.data_begin, art.data_size) else {
                continue;
            };
            if begin.saturating_add(size) > disk_len {
                continue;
            }
            let Some(actual_crc) = read_disk_chunk_crc32(&mut disk_file, begin, size) else {
                continue;
            };
            if let Some(expected_crc) = art.crc32 {
                if actual_crc != expected_crc {
                    continue;
                }
            } else if !art.on_disk {
                continue;
            }

            store.mark_segment_verified(nzo_id, fidx, seg.number, begin, size, actual_crc)?;
            verified_segs += 1;
            file_verified_bytes += seg.bytes;
        }

        if verified_segs > 0 {
            let actual_total = lfile.file_size.filter(|&s| s > 0).or(Some(disk_len));
            let all_done = verified_segs == nzb_file.segments.len();
            store.update_job_file_meta(nzo_id, fidx, actual_total, None, all_done)?;
            total_verified_bytes += file_verified_bytes.min(nzb_file.declared_bytes());
        }
    }

    Ok(total_verified_bytes)
}
