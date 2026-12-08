use super::{
    compute_speedlimit_display, effective_speedlimit_bps, estimate_cache_art, format_disk_norm,
    format_mb, format_pause_int, format_short_bytes, format_speed, parse_pause_duration_secs,
    parse_speed_limit_spec, query_disk_space_gb, API_VERSION,
};
use crate::web_api;
use axum::http::StatusCode;
use nzbrush_core::config::{redact_urls_in_text, PostProcessLevel, Priority};
use nzbrush_core::state::{JobRecord, JobStatus};
use nzbrush_engine::engine::{DeleteItemReport, NzbEngine};
use serde_json::{json, Map, Value};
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
                let mut ok = true;
                for id in ids {
                    ok &= engine.pause_job(id).unwrap_or(false);
                }
                return (StatusCode::OK, json!({ "status": ok }));
            }
            "resume" => {
                if ids.is_empty() {
                    engine.resume_global().await;
                    return (StatusCode::OK, json!({ "status": true }));
                }
                let mut ok = true;
                for id in ids {
                    ok &= engine.resume_job_async(id).await.unwrap_or(false);
                }
                return (StatusCode::OK, json!({ "status": ok }));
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
                let mut results: Vec<DeleteItemReport> = Vec::with_capacity(target_ids.len());
                let mut failed_ids: Vec<String> = Vec::new();
                let mut errors: Vec<String> = Vec::new();
                for id in target_ids {
                    match engine.delete_job_detailed(&id, del_files) {
                        Ok(rep) => {
                            let item_ok = rep.record_removed && (!del_files || rep.files_deleted);
                            if !item_ok {
                                failed_ids.push(id.clone());
                                if let Some(ref fe) = rep.file_error {
                                    errors.push(format!(
                                        "{}: {fe}",
                                        if rep.name.is_empty() {
                                            id.as_str()
                                        } else {
                                            rep.name.as_str()
                                        }
                                    ));
                                } else {
                                    errors.push(format!("{id}: failed to remove queue record"));
                                }
                            }
                            results.push(rep);
                        }
                        Err(e) => {
                            failed_ids.push(id.clone());
                            errors.push(format!("{id}: {e}"));
                            results.push(DeleteItemReport {
                                nzo_id: id,
                                name: String::new(),
                                record_removed: false,
                                files_requested: del_files,
                                files_deleted: false,
                                target_path: None,
                                file_error: Some(e.to_string()),
                            });
                        }
                    }
                }
                let all_ok = failed_ids.is_empty();
                let mut body = json!({
                    "status": all_ok,
                    "del_files": del_files,
                    "results": results,
                    "failed_ids": failed_ids,
                });
                if !errors.is_empty() {
                    body["error"] = json!(errors.join("; "));
                }
                return (StatusCode::OK, body);
            }
            "change_cat" => {
                let mut ok = !ids.is_empty();
                for id in ids {
                    ok &= engine.change_job_category(id, value2).unwrap_or(false);
                }
                return (StatusCode::OK, json!({ "status": ok }));
            }
            "priority" => {
                let Some(prio) = value2.parse::<i32>().ok().and_then(Priority::from_i32) else {
                    return (
                        StatusCode::BAD_REQUEST,
                        json!({ "status": false, "error": "Invalid priority value2" }),
                    );
                };
                let mut ok = !ids.is_empty();
                for id in ids {
                    ok &= engine.change_job_priority(id, prio).unwrap_or(false);
                }
                return (StatusCode::OK, json!({ "status": ok }));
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
                return (StatusCode::OK, json!({ "status": true }));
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
    let effective_limit_bps = effective_speedlimit_bps(&cfg_snap, diag.bandwidth_limit_bps);
    let speedlimit_display = compute_speedlimit_display(&cfg_snap, effective_limit_bps);
    let bps = diag.current_bytes_per_sec;
    let kbps = bps / 1024.0;
    let queue_timeleft = engine.format_timeleft(left_bytes);
    let eta = if bps >= 1.0 && left_bytes > 0 {
        let secs = ((left_bytes as f64) / bps).ceil() as i64;
        (jiff::Timestamp::now() + jiff::SignedDuration::from_secs(secs))
            .strftime("%H:%M %a %d %b")
            .to_string()
    } else {
        "unknown".to_string()
    };
    let (free1_gb, total1_gb) = query_disk_space_gb(&cfg_snap.download_dir);
    let (free2_gb, total2_gb) = if cfg_snap.complete_dir == cfg_snap.download_dir {
        (free1_gb, total1_gb)
    } else {
        query_disk_space_gb(&cfg_snap.complete_dir)
    };
    let warnings_count = engine.list_warnings().map(|w| w.len()).unwrap_or(0);
    let have_quota = cfg_snap.quota_size_bytes > 0;
    let left_quota_bytes = if have_quota {
        cfg_snap
            .quota_size_bytes
            .saturating_sub(diag.total_bytes_downloaded)
    } else {
        0
    };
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
    let eta_known = bps >= 1.0 && left_bytes > 0;
    let pause_int = format_pause_int(diag.pause_remaining_secs);

    let mut qobj = Map::new();
    qobj.insert("version".into(), json!(API_VERSION));
    qobj.insert("status".into(), json!(queue_status));
    let activity = match queue_status {
        "Downloading" if !download_activity && has_local_unpack => "UnpackingLocal",
        "Downloading" if !download_activity && has_active_postproc => "PostProcessing",
        "Downloading" if !download_activity => "Queued",
        "Idle" if has_active_postproc => "PostProcessing",
        status => status,
    };
    qobj.insert("activity".into(), json!(activity));
    qobj.insert("pp_waiting".into(), json!(pp_waiting));
    qobj.insert("pp_running".into(), json!(pp_running));
    let download_estimate = (transfer_total > 0)
        .then(|| json!({ "bytes_total": transfer_total, "bytes_left": transfer_left }));
    qobj.insert("download_estimate".into(), json!(download_estimate));
    qobj.insert("paused".into(), json!(diag.global_paused));
    qobj.insert("pause_int".into(), json!(pause_int));
    qobj.insert("pause_until".into(), json!(diag.pause_until_ts));
    qobj.insert("pause_reason".into(), json!(diag.last_pause_reason));
    qobj.insert("quota_paused".into(), json!(diag.quota_paused));
    qobj.insert(
        "paused_all".into(),
        json!(diag.global_paused && diag.pp_paused),
    );
    qobj.insert("pp_paused".into(), json!(diag.pp_paused));
    qobj.insert("diskspace1".into(), json!(format!("{free1_gb:.2}")));
    qobj.insert("diskspace1_norm".into(), json!(format_disk_norm(free1_gb)));
    qobj.insert("diskspace2".into(), json!(format!("{free2_gb:.2}")));
    qobj.insert("diskspace2_norm".into(), json!(format_disk_norm(free2_gb)));
    qobj.insert("diskspacetotal1".into(), json!(format!("{total1_gb:.2}")));
    qobj.insert("diskspacetotal2".into(), json!(format!("{total2_gb:.2}")));
    qobj.insert(
        "download_dir".into(),
        json!(cfg_snap.download_dir.to_string_lossy()),
    );
    qobj.insert(
        "complete_dir".into(),
        json!(cfg_snap.complete_dir.to_string_lossy()),
    );
    qobj.insert("speedlimit".into(), json!(speedlimit_display));
    qobj.insert(
        "speedlimit_abs".into(),
        json!(effective_limit_bps.to_string()),
    );
    qobj.insert("bandwidth_max".into(), json!(cfg_snap.bandwidth_max_bps));
    qobj.insert("have_warnings".into(), json!(warnings_count.to_string()));
    qobj.insert("finishaction".into(), Value::Null);
    qobj.insert(
        "quota".into(),
        json!(format_short_bytes(cfg_snap.quota_size_bytes)),
    );
    qobj.insert("quota_period".into(), json!(cfg_snap.quota_period));
    qobj.insert("have_quota".into(), json!(have_quota));
    qobj.insert(
        "left_quota".into(),
        json!(format_short_bytes(left_quota_bytes)),
    );
    qobj.insert("left_quota_bytes".into(), json!(left_quota_bytes));
    qobj.insert("quota_bytes".into(), json!(cfg_snap.quota_size_bytes));
    qobj.insert(
        "cache_art".into(),
        json!(estimate_cache_art(diag.current_cache_bytes)),
    );
    qobj.insert(
        "cache_size".into(),
        json!(format_short_bytes(diag.current_cache_bytes as u64)),
    );
    qobj.insert("kbpersec".into(), json!(format!("{kbps:.2}")));
    qobj.insert("bytespersec".into(), json!(bps));
    qobj.insert("speed".into(), json!(queue_speed(bps, sabconnect)));
    qobj.insert("timeleft".into(), json!(queue_timeleft));
    qobj.insert("eta".into(), json!(eta));
    qobj.insert("eta_known".into(), json!(eta_known));
    qobj.insert("size".into(), json!(format_mb(total_bytes)));
    qobj.insert("sizeleft".into(), json!(format_mb(left_bytes)));
    qobj.insert("bytes_total".into(), json!(total_bytes));
    qobj.insert("bytes_left".into(), json!(left_bytes));
    qobj.insert("page_bytes_total".into(), json!(page_bytes_total));
    qobj.insert("page_bytes_left".into(), json!(page_bytes_left));
    qobj.insert(
        "mb".into(),
        json!(format!("{:.2}", total_bytes as f64 / 1_048_576.0)),
    );
    qobj.insert(
        "mbleft".into(),
        json!(format!("{:.2}", left_bytes as f64 / 1_048_576.0)),
    );
    qobj.insert("noofslots".into(), json!(total_slots));
    qobj.insert("noofslots_total".into(), json!(total_unfiltered));
    qobj.insert("start".into(), json!(effective_start));
    qobj.insert(
        "limit".into(),
        json!(if limit == 0 { total_slots } else { limit }),
    );
    qobj.insert("finish".into(), json!(finish));
    qobj.insert("slots".into(), Value::Array(paged));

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
    let status_label = api_status_label(j.status);
    json!({
        "index": index,
        "nzo_id": j.nzo_id,
        "unpackopts": j.pp_level.as_i32().to_string(),
        "filename": j.name,
        "status": status_label,
        "activity": if local_unpack { "UnpackingLocal" } else { status_label },
        "fail_message": redact_urls_in_text(&j.fail_message),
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
