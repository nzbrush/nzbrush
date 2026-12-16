use super::{
    build_shared_runtime_fields, format_mb, format_speed, parse_pause_duration_secs,
    parse_speed_limit_spec, run_batch_delete,
};
use crate::web_api;
use axum::http::StatusCode;
use nzbrush_core::config::{
    collect_config_secrets, scrub_secrets_in_text, PostProcessLevel, Priority,
};
use nzbrush_core::state::{JobRecord, JobStatus};
use nzbrush_engine::engine::NzbEngine;
use serde_json::{json, Value};
use std::collections::HashMap;

pub(super) fn queue_speed(bps: f64, sabconnect: bool) -> String {
    if sabconnect && bps < 1024.0 {
        // The popup appends "B/s" to this label.
        format!("{bps:.0}")
    } else {
        format_speed(bps)
    }
}

pub(super) async fn handle_queue(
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
                if ids.is_empty() {
                    engine.pause_global(Some("Queue API pause".into())).await;
                    return (StatusCode::OK, json!({ "status": true }));
                }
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
            "delete" => {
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
                        engine.delete_job_detailed(id, df)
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
            "priority" => {
                let Some(prio) = value2.parse::<i32>().ok().and_then(Priority::from_i32) else {
                    return (
                        StatusCode::BAD_REQUEST,
                        json!({ "status": false, "error": "Invalid priority value2" }),
                    );
                };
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
                    if engine.change_job_priority(id, prio).unwrap_or(false) {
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
                let pw = params
                    .get("value3")
                    .or_else(|| params.get("password"))
                    .cloned();
                let new_name = if value2.is_empty() && pw.is_some() {
                    None
                } else {
                    Some(value2.to_string())
                };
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
            "cancel_timed_pause" => {
                engine.cancel_timed_pause();
                return (StatusCode::OK, json!({ "status": true }));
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
            "delete_nzf" => {
                let target_ids = if !value2.is_empty() {
                    value2
                } else {
                    params.get("nzf_ids").map(|s| s.as_str()).unwrap_or("")
                };
                let ok = engine
                    .delete_job_files_by_nzf_ids(value, target_ids)
                    .unwrap_or(false);
                return (StatusCode::OK, json!({ "status": ok }));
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
    let mut jobs = all_jobs;
    if let Some(cat) = params.get("cat").filter(|s| !s.is_empty() && *s != "*") {
        let cats: Vec<String> = cat
            .split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        jobs.retain(|j| cats.iter().any(|c| j.category.eq_ignore_ascii_case(c)));
    }
    if let Some(q) = params.get("search").filter(|s| !s.trim().is_empty()) {
        jobs.retain(|j| web_api::matches_queue_search(j, q));
    }
    if let Some(filter_ids) = params.get("nzo_ids").filter(|s| !s.is_empty()) {
        let set: std::collections::HashSet<&str> = filter_ids.split(',').collect();
        jobs.retain(|j| set.contains(j.nzo_id.as_str()));
    }

    let total_slots = jobs.len();
    let total_bytes: u64 = jobs.iter().map(|j| j.bytes_total).sum();
    let left_bytes: u64 = jobs
        .iter()
        .map(|j| j.bytes_total.saturating_sub(j.bytes_downloaded))
        .sum();

    let start: usize = params
        .get("start")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let limit: usize = params
        .get("limit")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    let (effective_start, paged_jobs): (usize, Vec<(usize, &JobRecord)>) = if limit > 0 {
        (
            start,
            jobs.iter().enumerate().skip(start).take(limit).collect(),
        )
    } else {
        (0, jobs.iter().enumerate().collect())
    };
    let page_bytes_total: u64 = paged_jobs.iter().map(|(_, j)| j.bytes_total).sum();
    let page_bytes_left: u64 = paged_jobs
        .iter()
        .map(|(_, j)| j.bytes_total.saturating_sub(j.bytes_downloaded))
        .sum();
    let paged: Vec<Value> = paged_jobs
        .into_iter()
        .map(|(idx, j)| {
            let mut slot = job_to_queue_slot(idx, j, engine, is_local_unpack(j));
            if let Some(p) = fetching.get(&j.nzo_id) {
                slot["status"] = json!("Fetching");
                slot["activity"] = json!("Fetching");
                slot["mbmissing"] = json!(format!("{:.2}", p.missing_bytes as f64 / 1_048_576.0));
            }
            slot
        })
        .collect();

    let cfg_snap = engine.config_snapshot();
    let diag = engine.diagnostics();
    let bps = diag.current_bytes_per_sec;
    let queue_timeleft = engine.format_timeleft(left_bytes);
    let eta_known = bps >= 1.0 && left_bytes > 0;
    let eta = if eta_known {
        let secs = ((left_bytes as f64) / bps).ceil() as i64;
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

    qobj.extend(json_map! {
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
        "mb": format!("{:.2}", total_bytes as f64 / 1_048_576.0),
        "mbleft": format!("{:.2}", left_bytes as f64 / 1_048_576.0),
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

fn job_to_queue_slot(index: usize, j: &JobRecord, engine: &NzbEngine, local_unpack: bool) -> Value {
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
    let secrets = collect_config_secrets(&engine.config_snapshot());
    let status_label = api_status_label(j.status);
    json!({
        "index": index,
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
        "mb": format!("{:.2}", j.bytes_total as f64 / 1_048_576.0),
        "mbleft": format!("{:.2}", left as f64 / 1_048_576.0),
        "mbmissing": "0.00",
        "percentage": pct.to_string(),
        "size": format_mb(j.bytes_total),
        "sizeleft": format_mb(left),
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

pub(super) fn handle_move_nzf_bulk(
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

    let ok = engine
        .move_job_files_direction(nzo_id, nzf_ids, direction, size)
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

pub(super) fn handle_get_files(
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

    let files = engine.get_job_files(nzo_id).unwrap_or_default();
    let list: Vec<Value> = files
        .into_iter()
        .filter(|f| !f.deleted)
        .map(|f| {
            let bytes_left = if f.completed {
                0u64
            } else {
                let verified_bytes: u64 = engine
                    .get_file_segments(&f.nzo_id, f.file_index)
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|s| s.state == nzbrush_core::state::SegmentState::Verified)
                    .map(|s| s.decoded_len.unwrap_or(s.declared_bytes))
                    .sum();
                f.declared_bytes.saturating_sub(verified_bytes)
            };
            json!({
                "id": f.file_index,
                "nzf_id": format!("{}_{}", f.nzo_id, f.file_index),
                "filename": f.filename,
                "status": if f.completed { "finished" } else { "active" },
                "bytes": format!("{:.2}", f.declared_bytes as f64),
                "bytes_left": bytes_left,
                "mb": format!("{:.2}", f.declared_bytes as f64 / 1_048_576.0),
                "mbleft": format!("{:.2}", bytes_left as f64 / 1_048_576.0),
                "age": job_age,
                "is_par2": f.is_par2,
            })
        })
        .collect();
    (StatusCode::OK, json!({ "files": list }))
}

pub(super) fn handle_switch(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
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
