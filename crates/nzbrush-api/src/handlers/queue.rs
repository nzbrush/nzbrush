mod edits;
use super::{
    build_shared_runtime_fields, format_mb, format_speed, parse_pause_duration_secs,
    parse_speed_limit_spec, run_batch_delete, run_blocking_api,
};
use crate::web_api;
use axum::http::StatusCode;
use nzbrush_core::config::{collect_config_secrets, scrub_secrets_in_text, PostProcessLevel};
use nzbrush_core::state::{JobRecord, JobStatus};
use nzbrush_engine::engine::NzbEngine;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;

// *Arr converts these decimal MiB strings back to bytes, unlike the rounded
// human-readable size labels. 1/2^20 = 5^20/10^20, so no rounding is needed.
fn wire_mb(bytes: u64) -> String {
    const MIB: u64 = 1 << 20;
    let fraction = u128::from(bytes % MIB) * 5u128.pow(20);
    let mut value = format!("{}.{fraction:020}", bytes / MIB);
    // Preserve at least two decimal places, including the legacy "0.00".
    let keep = value.trim_end_matches('0').len().max(value.len() - 18);
    value.truncate(keep);
    value
}

pub(super) fn is_password_failure_message(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("archive requires a password") || lower.contains("tried password sources:")
}

pub(super) fn queue_speed(bps: f64, sabconnect: bool) -> String {
    if sabconnect && bps < 1024.0 {
        // The popup appends "B/s" to this label.
        format!("{bps:.0}")
    } else {
        format_speed(bps)
    }
}

pub(super) async fn handle_queue(
    engine: Arc<NzbEngine>,
    params: HashMap<String, String>,
    sabconnect: bool,
) -> (StatusCode, Value) {
    if let Some(action) = params.get("name").map(|s| s.to_ascii_lowercase()) {
        let value = params.get("value").map(|s| s.as_str()).unwrap_or("");
        let ids: Vec<&str> = value
            .split(',')
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        match action.as_str() {
            "pause" if ids.is_empty() => {
                engine.pause_global(Some("Queue API pause".into())).await;
                return (StatusCode::OK, json!({ "status": true }));
            }
            "resume" => {
                if ids.is_empty() {
                    engine.resume_global().await;
                    return (
                        StatusCode::OK,
                        json!({ "status": true, "quota_paused": engine.is_quota_paused() }),
                    );
                }
                let total = ids.len();
                let mut updated = 0usize;
                let mut failed_ids: Vec<&str> = Vec::new();
                for id in ids {
                    if engine.resume_job_async(id).await.unwrap_or(false) {
                        updated += 1;
                    } else {
                        failed_ids.push(id);
                    }
                }
                let ok = updated == total;
                return (
                    StatusCode::OK,
                    json!({
                        "status": ok,
                        "updated": updated,
                        "total": total,
                        "failed_ids": failed_ids,
                    }),
                );
            }
            "pause_for" => {
                let secs = match parse_pause_duration_secs(Some(&value.to_string())) {
                    Ok(Some(s)) => s,
                    Ok(None) => {
                        return (
                            StatusCode::BAD_REQUEST,
                            json!({ "status": false, "error": "Missing pause duration" }),
                        );
                    }
                    Err(msg) => {
                        return (
                            StatusCode::BAD_REQUEST,
                            json!({ "status": false, "error": msg }),
                        );
                    }
                };
                engine.pause_global_for(secs, None).await;
                return (
                    StatusCode::OK,
                    json!({ "status": true, "pause_secs": secs }),
                );
            }
            "pause_all" => {
                engine
                    .pause_global(Some("Queue API pause_all".into()))
                    .await;
                engine.pause_pp();
                return (StatusCode::OK, json!({ "status": true }));
            }
            "resume_all" => {
                engine.resume_global().await;
                engine.resume_pp();
                return (
                    StatusCode::OK,
                    json!({ "status": true, "quota_paused": engine.is_quota_paused() }),
                );
            }
            _ => {}
        }
    }

    run_blocking_api("queue", move || {
        handle_queue_sync(&engine, &params, sabconnect)
    })
    .await
}

// Only simplify the dialog on positive evidence. Zero progress alone can
// also mean a resumed job or a preallocated file awaiting its first article.
fn pristine_for_removal(job: &JobRecord, root: &std::path::Path) -> bool {
    if !matches!(
        job.status,
        JobStatus::Queued | JobStatus::Paused | JobStatus::Fetching
    ) || job.bytes_downloaded != 0
        || job.retry_count != 0
        || job.work_dir.parent() != Some(root)
        || job.work_dir.file_name() != Some(std::ffi::OsStr::new(&job.nzo_id))
    {
        return false;
    }
    match job.work_dir.symlink_metadata() {
        Err(e) => return e.kind() == std::io::ErrorKind::NotFound,
        Ok(meta) if !meta.is_dir() => return false,
        _ => {}
    }
    job.work_dir.read_dir().is_ok_and(|mut entries| {
        entries.all(|entry| {
            entry.is_ok_and(|e| {
                // Ingest creates this recovery marker before any download.
                e.file_name() == "__nzbrush_job.nzb" && e.file_type().is_ok_and(|ty| ty.is_file())
            })
        })
    })
}

fn handle_queue_sync(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
    sabconnect: bool,
) -> (StatusCode, Value) {
    if let Some(action) = params.get("name").map(|s| s.to_ascii_lowercase()) {
        let value = params.get("value").map(|s| s.as_str()).unwrap_or("");
        let value2 = params.get("value2").map(|s| s.as_str()).unwrap_or("");
        let ids: Vec<&str> = value
            .split(',')
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();

        match action.as_str() {
            "pause" => {
                let total = ids.len();
                let mut updated = 0usize;
                let mut failed_ids: Vec<&str> = Vec::new();
                for id in ids {
                    if engine.pause_job(id).unwrap_or(false) {
                        updated += 1;
                    } else {
                        failed_ids.push(id);
                    }
                }
                let ok = updated == total;
                return (
                    StatusCode::OK,
                    json!({
                        "status": ok,
                        "updated": updated,
                        "total": total,
                        "failed_ids": failed_ids,
                    }),
                );
            }
            "delete_preview" => {
                let selected: std::collections::HashSet<_> = ids.into_iter().collect();
                let root = engine.config_snapshot().download_dir;
                let Ok(jobs) = engine.list_active_jobs() else {
                    return (StatusCode::INTERNAL_SERVER_ERROR, json!({"status": false}));
                };
                let pristine: Vec<_> = jobs
                    .iter()
                    .filter(|j| {
                        selected.contains(j.nzo_id.as_str()) && pristine_for_removal(j, &root)
                    })
                    .map(|j| &j.nzo_id)
                    .collect();
                return (
                    StatusCode::OK,
                    json!({"status": true, "pristine_ids": pristine}),
                );
            }
            "delete" => {
                let file_ids = params
                    .get("delete_file_ids")
                    .map(|v| v.split(',').collect::<std::collections::HashSet<_>>());
                let del_files = params
                    .get("del_files")
                    .map(|s| s == "1" || s.eq_ignore_ascii_case("true"))
                    .unwrap_or(false);
                let target_ids: Vec<String> = if value == "all" {
                    engine
                        .list_active_jobs()
                        .unwrap_or_default()
                        .into_iter()
                        // "all" means the visible Queue; PP-owned jobs live in History.
                        .filter(|j| !j.status.is_postproc())
                        .map(|j| j.nzo_id)
                        .collect()
                } else {
                    ids.iter().map(|s| (*s).to_string()).collect()
                };
                if target_ids.is_empty() && value != "all" {
                    return (
                        StatusCode::BAD_REQUEST,
                        json!({
                            "status": false,
                            "error": "No queue job IDs specified",
                            "results": [],
                            "failed_ids": [],
                        }),
                    );
                }
                return (
                    StatusCode::OK,
                    run_batch_delete(target_ids, del_files, "queue", |id, df| {
                        engine.delete_job_detailed(
                            id,
                            df && file_ids.as_ref().is_none_or(|set| set.contains(id)),
                        )
                    }),
                );
            }
            "change_cat" => {
                if ids.is_empty() {
                    return (
                        StatusCode::BAD_REQUEST,
                        json!({
                            "status": false,
                            "error": "No queue job IDs specified",
                            "updated": 0,
                            "total": 0,
                        }),
                    );
                }
                let total = ids.len();
                let mut updated = 0usize;
                let mut failed_ids: Vec<&str> = Vec::new();
                for id in ids {
                    if engine.change_job_category(id, value2).unwrap_or(false) {
                        updated += 1;
                    } else {
                        failed_ids.push(id);
                    }
                }
                let ok = updated == total;
                return (
                    StatusCode::OK,
                    json!({
                        "status": ok,
                        "updated": updated,
                        "total": total,
                        "failed_ids": failed_ids,
                    }),
                );
            }
            "priority" => return edits::priority(engine, &ids, value2),
            "change_opts" => {
                let Some(pp) = value2
                    .parse::<i32>()
                    .ok()
                    .and_then(PostProcessLevel::from_i32)
                else {
                    return (
                        StatusCode::BAD_REQUEST,
                        json!({ "status": false, "error": "Invalid pp value2" }),
                    );
                };
                let mut ok = !ids.is_empty();
                for id in ids {
                    ok &= engine
                        .change_job_options(id, None, Some(pp), None, None)
                        .unwrap_or(false);
                }
                return (StatusCode::OK, json!({ "status": ok }));
            }
            "change_script" => {
                let mut ok = !ids.is_empty();
                for id in ids {
                    ok &= engine
                        .change_job_options(id, None, None, Some(value2.to_string()), None)
                        .unwrap_or(false);
                }
                return (StatusCode::OK, json!({ "status": ok }));
            }
            "rename" => {
                let (new_name, pw) = edits::rename_values(value2, params);
                let ok = engine
                    .change_job_options(value, new_name, None, None, pw)
                    .unwrap_or(false);
                return (StatusCode::OK, json!({ "status": ok }));
            }
            "set_password" => {
                let ok = engine
                    .change_job_options(value, None, None, None, Some(value2.to_string()))
                    .unwrap_or(false);
                return (StatusCode::OK, json!({ "status": ok }));
            }
            "cancel_timed_pause" => {
                engine.cancel_timed_pause();
                return (StatusCode::OK, json!({ "status": true }));
            }
            "pause_nzf" | "resume_nzf" | "retry_nzf" | "delete_nzf" => {
                let files = if value2.is_empty() {
                    params.get("nzf_ids").map(String::as_str).unwrap_or("")
                } else {
                    value2
                };
                return match engine.edit_download_files(value, files, &action, 1) {
                    Ok(true) => (StatusCode::OK, json!({"status":true})),
                    _ if action == "delete_nzf" => (StatusCode::OK, json!({"status":false})),
                    _ => (
                        StatusCode::CONFLICT,
                        json!({"status":false,"error":"File selection is unavailable or the job is busy","code":"file_edit_conflict"}),
                    ),
                };
            }
            "sort" => {
                let sort_by = params
                    .get("sort")
                    .filter(|s| !s.is_empty())
                    .map(|s| s.as_str())
                    .unwrap_or(if !value.is_empty() { value } else { "name" });
                let dir_str = params
                    .get("dir")
                    .filter(|s| !s.is_empty())
                    .map(|s| s.as_str())
                    .unwrap_or(if !value2.is_empty() { value2 } else { "asc" });
                let ascending = !dir_str.eq_ignore_ascii_case("desc");
                let ok = engine.sort_queue(sort_by, ascending).unwrap_or(false);
                return (
                    StatusCode::OK,
                    json!({ "status": ok, "sort": sort_by, "dir": if ascending { "asc" } else { "desc" } }),
                );
            }
            "move" => {
                let mut seen = std::collections::HashSet::with_capacity(ids.len());
                let unique_ids: Vec<&str> = ids.into_iter().filter(|id| seen.insert(*id)).collect();
                if unique_ids.is_empty() {
                    return (
                        StatusCode::BAD_REQUEST,
                        json!({
                            "status": false,
                            "error": "No queue job IDs specified",
                            "updated": 0,
                            "total": 0,
                            "failed_ids": [],
                        }),
                    );
                }
                let target_spec = if !value2.trim().is_empty() {
                    value2.trim()
                } else {
                    params
                        .get("dir")
                        .filter(|s| !s.trim().is_empty())
                        .or_else(|| params.get("target").filter(|s| !s.trim().is_empty()))
                        .map(|s| s.trim())
                        .unwrap_or("")
                };
                if target_spec.is_empty() {
                    return (
                        StatusCode::BAD_REQUEST,
                        json!({
                            "status": false,
                            "error": "Missing queue move target",
                            "updated": 0,
                            "total": unique_ids.len(),
                            "failed_ids": unique_ids,
                        }),
                    );
                }
                return match engine.move_queue_jobs(&unique_ids, target_spec) {
                    Ok(Ok(rep)) => (
                        StatusCode::OK,
                        json!({
                            "status": rep.updated == rep.total,
                            "updated": rep.updated,
                            "moved": rep.moved,
                            "total": rep.total,
                            "failed_ids": rep.failed_ids,
                        }),
                    ),
                    Ok(Err(msg)) if msg.starts_with("Invalid queue move target") => (
                        StatusCode::BAD_REQUEST,
                        json!({
                            "status": false,
                            "error": msg,
                            "updated": 0,
                            "moved": 0,
                            "total": unique_ids.len(),
                            "failed_ids": unique_ids,
                        }),
                    ),
                    Ok(Err(msg)) => (
                        StatusCode::OK,
                        json!({
                            "status": false,
                            "error": msg,
                            "updated": 0,
                            "moved": 0,
                            "total": unique_ids.len(),
                            "failed_ids": unique_ids,
                        }),
                    ),
                    Err(e) => (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        json!({ "status": false, "error": e.to_string() }),
                    ),
                };
            }
            "speedlimit" => {
                let cfg_snap = engine.config_snapshot();
                if let Some((bps, pct)) =
                    parse_speed_limit_spec(value, cfg_snap.bandwidth_max_bps, true)
                {
                    engine.set_speed_limit_spec(bps, pct);
                    return (
                        StatusCode::OK,
                        json!({
                            "status": true,
                            "speedlimit": bps,
                            "speedlimit_abs": bps,
                            "speedlimit_percent": pct,
                        }),
                    );
                }
                return (
                    StatusCode::BAD_REQUEST,
                    json!({ "status": false, "error": format!("Invalid speedlimit value '{value}'") }),
                );
            }
            _ => {}
        }
    }

    // Jobs past their transfer belong to History (as `Queued` while they wait for a PP
    // slot); the Queue lists only work the downloader owns, plus jobs fetching PAR2
    // recovery volumes, whose transfer is the selected volumes only.
    let standby = engine.standby_candidates().unwrap_or_default();
    let fetching = engine.par2_fetch_progress();
    let mut pp_jobs: Vec<JobRecord> = Vec::new();
    let mut all_jobs: Vec<JobRecord> = Vec::new();
    for mut j in engine.list_active_jobs().unwrap_or_default() {
        if let Some(p) = fetching.get(&j.nzo_id) {
            j.status = JobStatus::Downloading;
            j.bytes_downloaded = j.bytes_total.saturating_sub(p.left_bytes());
            all_jobs.push(j);
        } else if j.status.is_postproc() {
            pp_jobs.push(j);
        } else {
            all_jobs.push(j);
        }
    }
    let pp_running_ids = engine.active_postproc_jobs();
    let pp_waiting = pp_jobs
        .iter()
        .filter(|j| j.status == JobStatus::Verifying && !pp_running_ids.contains(&j.nzo_id))
        .count();
    let pp_running = pp_jobs.len() - pp_waiting;
    let total_unfiltered = all_jobs.len();
    let has_active_download = all_jobs.iter().any(|j| {
        if standby.contains(&j.nzo_id) {
            return false;
        }
        matches!(
            j.status,
            JobStatus::Downloading | JobStatus::Fetching | JobStatus::Queued
        )
    });
    let has_active_postproc = !pp_jobs.is_empty();
    let local_unpack_jobs = engine.local_unpack_jobs();
    let is_local_unpack =
        |j: &JobRecord| j.status == JobStatus::Downloading && local_unpack_jobs.contains(&j.nzo_id);
    let download_activity = all_jobs.iter().any(|j| {
        matches!(j.status, JobStatus::Downloading | JobStatus::Fetching) && !is_local_unpack(j)
    });
    // The header is global even when the page is filtered. PAR2 reserve volumes left
    // in a post-processing job's manifest do not contribute to its transfer estimate.
    let (transfer_total, transfer_left) = all_jobs
        .iter()
        .filter(|j| !standby.contains(&j.nzo_id))
        .filter(|j| {
            matches!(
                j.status,
                JobStatus::Queued | JobStatus::Paused | JobStatus::Downloading
            ) && !is_local_unpack(j)
        })
        .fold((0u64, 0u64), |(total, left), j| {
            (
                total + j.bytes_total,
                left + j.bytes_total.saturating_sub(j.bytes_downloaded),
            )
        });
    let has_local_unpack = all_jobs.iter().any(is_local_unpack);
    // Include off-page activity in the rate reset key without returning filtered job IDs.
    let transfer_key = {
        use std::hash::{DefaultHasher, Hash, Hasher};
        let mut transfer_ids: Vec<_> = all_jobs
            .iter()
            .filter(|j| j.status == JobStatus::Downloading && !is_local_unpack(j))
            .map(|j| j.nzo_id.as_str())
            .collect();
        transfer_ids.sort_unstable();
        let mut hasher = DefaultHasher::new();
        transfer_ids.hash(&mut hasher);
        format!("{:016x}", hasher.finish())
    };
    #[derive(Clone, Copy)]
    struct QueueSlotMoveMeta {
        unfiltered_idx: usize,
        can_move_up: bool,
        can_move_down: bool,
    }

    let mut slot_meta: Vec<QueueSlotMoveMeta> = (0..all_jobs.len())
        .map(|idx| QueueSlotMoveMeta {
            unfiltered_idx: idx,
            can_move_up: false,
            can_move_down: false,
        })
        .collect();
    {
        let mut seen_prio_before: std::collections::HashSet<i32> = std::collections::HashSet::new();
        for (idx, j) in all_jobs.iter().enumerate() {
            let is_movable = !fetching.contains_key(&j.nzo_id) && !j.status.is_postproc();
            if is_movable {
                slot_meta[idx].can_move_up = !seen_prio_before.insert(j.priority.as_i32());
            }
        }
        let mut seen_prio_after: std::collections::HashSet<i32> = std::collections::HashSet::new();
        for (idx, j) in all_jobs.iter().enumerate().rev() {
            let is_movable = !fetching.contains_key(&j.nzo_id) && !j.status.is_postproc();
            if is_movable {
                slot_meta[idx].can_move_down = !seen_prio_after.insert(j.priority.as_i32());
            }
        }
    }

    let mut jobs: Vec<(QueueSlotMoveMeta, JobRecord)> =
        slot_meta.into_iter().zip(all_jobs).collect();
    if let Some(cat) = params.get("cat").filter(|s| !s.is_empty() && *s != "*") {
        let cats: Vec<String> = cat
            .split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        let in_category = |j: &JobRecord| cats.iter().any(|c| j.category.eq_ignore_ascii_case(c));
        jobs.retain(|(_, j)| in_category(j));
        pp_jobs.retain(in_category);
    }
    if let Some(q) = params.get("search").filter(|s| !s.trim().is_empty()) {
        jobs.retain(|(_, j)| web_api::matches_queue_search(j, q));
        pp_jobs.retain(|j| web_api::matches_queue_search(j, q));
    }
    if let Some(filter_ids) = params.get("nzo_ids").filter(|s| !s.is_empty()) {
        let set: std::collections::HashSet<&str> = filter_ids.split(',').collect();
        jobs.retain(|(_, j)| set.contains(j.nzo_id.as_str()));
        pp_jobs.retain(|j| set.contains(j.nzo_id.as_str()));
    }

    let total_slots = jobs.len();
    let total_bytes: u64 = jobs.iter().map(|(_, j)| j.bytes_total).sum();
    let left_bytes: u64 = jobs
        .iter()
        .map(|(_, j)| j.bytes_total.saturating_sub(j.bytes_downloaded))
        .sum();

    let start: usize = params
        .get("start")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let limit: usize = params
        .get("limit")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    let (effective_start, paged_jobs): (usize, Vec<&(QueueSlotMoveMeta, JobRecord)>) = if limit > 0
    {
        (start, jobs.iter().skip(start).take(limit).collect())
    } else {
        (0, jobs.iter().collect())
    };
    let page_bytes_total: u64 = paged_jobs.iter().map(|(_, j)| j.bytes_total).sum();
    let page_bytes_left: u64 = paged_jobs
        .iter()
        .map(|(_, j)| j.bytes_total.saturating_sub(j.bytes_downloaded))
        .sum();
    let paged: Vec<Value> = paged_jobs
        .into_iter()
        .map(|(meta, j)| {
            let mut slot = job_to_queue_slot(
                meta.unfiltered_idx,
                meta.can_move_up,
                meta.can_move_down,
                j,
                engine,
                is_local_unpack(j),
            );
            if standby.contains(&j.nzo_id) {
                slot["standby"] = json!(true);
                slot["activity"] = json!("Standby");
            }
            if let Some(p) = fetching.get(&j.nzo_id) {
                slot["status"] = json!("Fetching");
                slot["activity"] = json!("Fetching");
                slot["needs_password"] = json!(false);
                slot["mbmissing"] = json!(wire_mb(p.missing_bytes));
                slot["postproc_progress"] = json!(engine.postproc_progress(&j.nzo_id));
            }
            if slot["activity"] == "Downloading" {
                if let Some((id, bytes)) = engine.download_stream_counter(&j.nzo_id) {
                    slot["download_stream_id"] = json!(id.simple().to_string());
                    slot["download_counter"] = json!(bytes);
                }
            }
            slot
        })
        .collect();

    let cfg_snap = engine.config_snapshot();
    let diag = engine.diagnostics();
    let bps = diag.current_bytes_per_sec;
    let eta_bytes: u64 = jobs
        .iter()
        .filter(|(_, j)| !standby.contains(&j.nzo_id))
        .map(|(_, j)| j.bytes_total.saturating_sub(j.bytes_downloaded))
        .sum();
    let queue_timeleft = engine.format_timeleft(eta_bytes);
    let eta_known = bps >= 1.0 && eta_bytes > 0;
    let eta = if eta_known {
        let secs = ((eta_bytes as f64) / bps).ceil() as i64;
        (jiff::Timestamp::now() + jiff::SignedDuration::from_secs(secs))
            .strftime("%H:%M %a %d %b")
            .to_string()
    } else {
        "unknown".to_string()
    };
    let warnings_count = engine.list_warnings().map(|w| w.len()).unwrap_or(0);
    let (left_quota_bytes, mut qobj) =
        build_shared_runtime_fields(&cfg_snap, &diag, warnings_count);
    let finish = if limit == 0 {
        0
    } else {
        effective_start + paged.len()
    };
    let queue_status = if diag.global_paused {
        "Paused"
    } else if has_active_download {
        "Downloading"
    } else {
        "Idle"
    };
    let activity = match queue_status {
        "Downloading" if !download_activity && has_local_unpack => "UnpackingLocal",
        "Downloading" if !download_activity && has_active_postproc => "PostProcessing",
        "Downloading" if !download_activity => "Queued",
        "Idle" if has_active_postproc => "PostProcessing",
        status => status,
    };
    let download_estimate = (transfer_total > 0)
        .then(|| json!({ "bytes_total": transfer_total, "bytes_left": transfer_left }));

    // Running work is separate from download slots and their pagination.
    // Preserve the request's filters and never expose a work path or password.
    let pp_secrets = std::cell::OnceCell::new();
    let active_progress: Vec<_> = pp_jobs
        .iter()
        .filter(|j| pp_running_ids.contains(&j.nzo_id))
        .filter_map(|j| {
            let progress = engine.postproc_progress(&j.nzo_id)?;
            Some(json!({
                "nzo_id": j.nzo_id,
                "filename": scrub_secrets_in_text(&j.name, pp_secrets.get_or_init(|| collect_config_secrets(&cfg_snap))),
                "progress": progress,
            }))
        })
        .collect();
    qobj.extend(json_map! {
        "postproc_progress": active_progress,
        "auto_sort": if nzbrush_core::config::valid_auto_sort(&cfg_snap.auto_sort) {
            cfg_snap.auto_sort.as_str()
        } else { "" },
        "status": queue_status,
        "activity": activity,
        "pp_waiting": pp_waiting,
        "pp_running": pp_running,
        "download_estimate": download_estimate,
        "pause_reason": diag.last_pause_reason,
        "quota_paused": diag.quota_paused,
        "bandwidth_max": cfg_snap.bandwidth_max_bps,
        "quota_period": cfg_snap.quota_period,
        "left_quota_bytes": left_quota_bytes,
        "quota_bytes": cfg_snap.download_quota_limit(),
        "quota_used_bytes": diag.quota_bytes_used,
        "bytespersec": bps,
        "download_counter": diag.total_bytes_downloaded,
        "transfer_key": transfer_key,
        "speed": queue_speed(bps, sabconnect),
        "timeleft": queue_timeleft,
        "eta": eta,
        "eta_known": eta_known,
        "size": format_mb(total_bytes),
        "sizeleft": format_mb(left_bytes),
        "bytes_total": total_bytes,
        "bytes_left": left_bytes,
        "page_bytes_total": page_bytes_total,
        "page_bytes_left": page_bytes_left,
        "mb": wire_mb(total_bytes),
        "mbleft": wire_mb(left_bytes),
        "startup_repair_pending": engine.startup_repair_pending(),
        "noofslots": total_slots,
        "noofslots_total": total_unfiltered,
        "start": effective_start,
        "limit": if limit == 0 { total_slots } else { limit },
        "finish": finish,
        "slots": paged,
    });

    (StatusCode::OK, json!({ "queue": Value::Object(qobj) }))
}

pub(super) fn api_status_label(status: JobStatus) -> &'static str {
    match status {
        JobStatus::Fetching => "Grabbing",
        JobStatus::Unpacking => "Extracting",
        JobStatus::RunningScript => "Running",
        other => other.as_str(),
    }
}

fn job_to_queue_slot(
    index: usize,
    can_move_up: bool,
    can_move_down: bool,
    j: &JobRecord,
    engine: &NzbEngine,
    local_unpack: bool,
) -> Value {
    let left = j.bytes_total.saturating_sub(j.bytes_downloaded);
    let pct = (j.bytes_downloaded * 100)
        .checked_div(j.bytes_total)
        .map_or(0, |v| v.min(100));
    let now_ts = jiff::Timestamp::now().as_second();
    let avg_age = format_age_short(now_ts.saturating_sub(j.post_date.unwrap_or(j.created_at)));
    let mut labels: Vec<String> = Vec::new();
    if j.recovered_incomplete {
        labels.push("INCOMPLETE".to_string());
    }
    if j.duplicate_of.is_some() {
        labels.push("DUPLICATE".to_string());
    }
    let needs_password =
        j.status == JobStatus::Paused && is_password_failure_message(&j.fail_message);
    let secrets = collect_config_secrets(&engine.config_snapshot());
    let status_label = api_status_label(j.status);
    json!({
        "index": index,
        "can_move_up": can_move_up,
        "can_move_down": can_move_down,
        "needs_password": needs_password,
        "nzo_id": j.nzo_id,
        "unpackopts": j.pp_level.as_i32().to_string(),
        "filename": scrub_secrets_in_text(&j.name, &secrets),
        "status": status_label,
        "activity": if local_unpack { "UnpackingLocal" } else { status_label },
        "fail_message": scrub_secrets_in_text(&j.fail_message, &secrets),
        "cat": j.category,
        "priority": j.priority.label(),
        "pp": j.pp_level.as_i32(),
        "script": j.script,
        "labels": labels,
        "password": j.password.as_deref().unwrap_or(""),
        "bytes_total": j.bytes_total,
        "bytes_downloaded": j.bytes_downloaded,
        "bytes_left": left,
        "mb": wire_mb(j.bytes_total),
        "mbleft": wire_mb(left),
        "mbmissing": "0.00",
        "percentage": pct.to_string(),
        "size": format_mb(j.bytes_total),
        "sizeleft": format_mb(left),
        "download_health": engine.download_health(&j.nzo_id),
        "direct_unpack": engine.direct_unpack_progress(&j.nzo_id),
        "timeleft": engine.format_timeleft(left),
        "avg_age": avg_age,
        "time_added": j.created_at,
        "work_dir": j.work_dir.to_string_lossy(),
        "recovered_incomplete": j.recovered_incomplete,
        "recovered_files": j.recovered_files,
        "recovered_segments": j.recovered_segments,
    })
}

pub(super) async fn handle_move_nzf_bulk(
    engine: Arc<NzbEngine>,
    params: HashMap<String, String>,
) -> (StatusCode, Value) {
    run_blocking_api("move_nzf_bulk", move || {
        handle_move_nzf_bulk_sync(&engine, &params)
    })
    .await
}

fn handle_move_nzf_bulk_sync(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let Some(nzo_id) = params.get("value").filter(|s| !s.is_empty()) else {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing 'value' nzo_id" }),
        );
    };

    // Detect direction keyword (`top`, `bottom`, `up`, `down`) from `name` (when top-level mode=move_nzf_bulk),
    // `dir`, `direction`, `pos`, `to`, `target`, or `value3`.
    let name_param = params
        .get("name")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("move_nzf_bulk"));
    let name_is_dir = name_param
        .map(|n| {
            matches!(
                n.to_ascii_lowercase().as_str(),
                "top" | "bottom" | "up" | "down"
            )
        })
        .unwrap_or(false);

    let nzf_ids = params
        .get("nzf_ids")
        .or_else(|| params.get("value2"))
        .or_else(|| {
            if !name_is_dir {
                name_param.map(|_| params.get("name").unwrap())
            } else {
                None
            }
        })
        .map(|s| s.as_str())
        .unwrap_or("");
    if nzf_ids.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing 'nzf_ids' or 'value2' file identifiers" }),
        );
    }

    let direction = if name_is_dir {
        name_param.unwrap()
    } else {
        params
            .get("dir")
            .or_else(|| params.get("direction"))
            .or_else(|| params.get("pos"))
            .or_else(|| params.get("to"))
            .or_else(|| params.get("target"))
            .or_else(|| params.get("value3"))
            .or_else(|| {
                if params.contains_key("nzf_ids") {
                    params.get("value2")
                } else {
                    None
                }
            })
            .map(|s| s.as_str())
            .unwrap_or("0")
    };

    let size: usize =
        if direction.eq_ignore_ascii_case("up") || direction.eq_ignore_ascii_case("down") {
            match params
                .get("size")
                .and_then(|s| s.trim().parse::<usize>().ok())
                .filter(|&n| n > 0)
            {
                Some(n) => n,
                None => {
                    return (
                        StatusCode::OK,
                        json!({ "status": false, "error": "expects one parameter" }),
                    );
                }
            }
        } else {
            params
                .get("size")
                .and_then(|s| s.trim().parse::<usize>().ok())
                .unwrap_or(1)
                .max(1)
        };

    let dir = direction.trim().to_ascii_lowercase();
    let ok = (matches!(dir.as_str(), "top" | "bottom" | "up" | "down")
        || dir.parse::<usize>().is_ok())
        && engine
            .edit_download_files(nzo_id, nzf_ids, &dir, size)
            .unwrap_or(false);
    let current_nzf_ids: Vec<String> = engine
        .get_job_files(nzo_id)
        .unwrap_or_default()
        .into_iter()
        .filter(|f| !f.deleted)
        .map(|f| format!("{}_{}", f.nzo_id, f.file_index))
        .collect();
    (
        StatusCode::OK,
        json!({ "status": ok, "nzf_ids": current_nzf_ids }),
    )
}

fn format_age_short(age_secs: i64) -> String {
    let s = age_secs.max(0);
    if s < 60 {
        format!("{s}s")
    } else if s < 3600 {
        format!("{}m", s / 60)
    } else if s < 86_400 {
        format!("{}h", s / 3600)
    } else {
        format!("{}d", s / 86_400)
    }
}

pub(super) async fn handle_get_files(
    engine: Arc<NzbEngine>,
    params: HashMap<String, String>,
) -> (StatusCode, Value) {
    run_blocking_api("get_files", move || handle_get_files_sync(&engine, &params)).await
}

fn handle_get_files_sync(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let Some(nzo_id) = params.get("value").filter(|s| !s.is_empty()) else {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing 'value' nzo_id" }),
        );
    };
    let job = engine.get_job(nzo_id).ok().flatten();
    let now_ts = jiff::Timestamp::now().as_second();
    let job_age = job
        .as_ref()
        .map(|j| format_age_short(now_ts.saturating_sub(j.post_date.unwrap_or(j.created_at))))
        .unwrap_or_else(|| "0s".to_string());

    let published = job
        .as_ref()
        .is_some_and(|j| j.status == JobStatus::Completed && j.published);
    let cfg = engine.config_snapshot();
    let Ok((editable, files)) = engine.queue_file_details(nzo_id, job.as_ref()) else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"status":false,"error":"Cannot read file progress"}),
        );
    };
    let list: Vec<Value> = files
        .into_iter()
        .map(|d| {
            let f = d.file;
            let finished = f.completed || (published && !f.is_par2_recovery);
            let bytes_left = if finished {
                0
            } else {
                f.declared_bytes.saturating_sub(d.verified_bytes)
            };
            json!({
                "id": f.file_index,
                "nzf_id": format!("{}_{}", f.nzo_id, f.file_index),
                "filename": f.filename,
                "status": if finished { "finished" } else if d.held { "paused" } else { "active" },
                "editable": editable, "paused": !finished && d.held,
                "is_par2_recovery": f.is_par2_recovery,
                "on_demand": f.is_par2_recovery && !cfg.enable_all_par && cfg.enable_par_cleanup,
                "segments_total": d.total, "segments_verified": d.verified,
                "segments_missing": d.missing, "segments_failed": d.failed,
                "attempts": d.attempts, "verified_bytes": d.verified_bytes,
                "bytes": format!("{}.00", f.declared_bytes),
                "bytes_left": bytes_left,
                "mb": wire_mb(f.declared_bytes),
                "mbleft": wire_mb(bytes_left),
                "age": job_age,
                "is_par2": f.is_par2,
            })
        })
        .collect();
    (StatusCode::OK, json!({ "files": list }))
}

pub(super) async fn handle_switch(
    engine: Arc<NzbEngine>,
    params: HashMap<String, String>,
) -> (StatusCode, Value) {
    run_blocking_api("switch", move || handle_switch_sync(&engine, &params)).await
}

fn handle_switch_sync(engine: &NzbEngine, params: &HashMap<String, String>) -> (StatusCode, Value) {
    let Some(nzo_id) = params.get("value").filter(|s| !s.trim().is_empty()) else {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing 'value' nzo_id" }),
        );
    };
    let Some(target) = params.get("value2").filter(|s| !s.trim().is_empty()) else {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing 'value2' target index or nzo_id" }),
        );
    };
    match engine.switch_job_by_target(nzo_id, target) {
        Ok(Some((pos, prio))) => (
            StatusCode::OK,
            json!({
                "status": true,
                "result": {
                    "position": pos,
                    "priority": prio,
                }
            }),
        ),
        _ => (
            StatusCode::OK,
            json!({
                "status": false,
                "result": {
                    "position": -1,
                    "priority": 0,
                }
            }),
        ),
    }
}

pub(super) async fn handle_reshape_queue(
    engine: Arc<NzbEngine>,
    params: HashMap<String, String>,
) -> (StatusCode, Value) {
    run_blocking_api("reshape_queue", move || {
        let invalid = || {
            (
                StatusCode::BAD_REQUEST,
                json!({"status":false,"error":"Invalid queue selection"}),
            )
        };
        let Some(value) = params.get("value") else {
            return invalid();
        };
        let ids: Vec<_> = value.split(',').map(str::to_owned).collect();
        let split = match params.get("name").map(String::as_str) {
            Some("merge") if (2..=32).contains(&ids.len()) && !params.contains_key("nzf_ids") => {
                None
            }
            Some("split") if ids.len() == 1 => {
                let prefix = format!("{value}_");
                let Some(raw) = params.get("nzf_ids") else {
                    return invalid();
                };
                let parse = |s: &str| s.strip_prefix(&prefix)?.parse::<usize>().ok();
                let Some(files) = raw.split(',').map(parse).collect::<Option<Vec<_>>>() else {
                    return invalid();
                };
                Some(files)
            }
            _ => return invalid(),
        };
        match engine.reshape_queue(&ids, split.as_deref()) {
            Ok(created) => (StatusCode::OK, json!({"status":true,"nzo_ids":created})),
            Err(_) => (
                StatusCode::CONFLICT,
                json!({
                    "status":false,
                    "error":"Queue selection changed or incompatible",
                    "error_code":"reshape_conflict"
                }),
            ),
        }
    })
    .await
}
