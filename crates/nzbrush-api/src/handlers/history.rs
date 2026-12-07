use super::{format_mb, format_short_bytes, API_VERSION};
use crate::web_api;
use axum::http::StatusCode;
use nzbrush_core::config::{redact_url_secrets, redact_urls_in_text};
use nzbrush_core::state::{HistoryRecord, StageLogEntry};
use nzbrush_engine::engine::{DeleteItemReport, NzbEngine};
use serde_json::{json, Value};
use std::collections::HashMap;

pub(super) fn handle_warnings(engine: &NzbEngine, params: &HashMap<String, String>) -> (StatusCode, Value) {
    if params
        .get("name")
        .map(|s| s.eq_ignore_ascii_case("clear"))
        .unwrap_or(false)
    {
        let _ = engine.clear_warnings();
        return (StatusCode::OK, json!({ "status": true }));
    }
    let warnings: Vec<_> = engine
        
        .list_warnings()
        .unwrap_or_default()
        .into_iter()
        .map(|mut w| {
            w.text = redact_urls_in_text(&w.text);
            w
        })
        .collect();
    (StatusCode::OK, json!({ "warnings": warnings }))
}

pub(super) fn handle_history(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
    sabconnect_history: bool,
) -> (StatusCode, Value) {
    if let Some(action) = params.get("name").map(|s| s.to_ascii_lowercase()) {
        let value = params.get("value").map(|s| s.as_str()).unwrap_or("");
        match action.as_str() {
            "delete" => {
                let del_files = params
                    .get("del_files")
                    .map(|s| s == "1" || s.eq_ignore_ascii_case("true"))
                    .unwrap_or(false);
                let include_archived = params
                    .get("archive")
                    .map(|s| s == "1" || s.eq_ignore_ascii_case("true"))
                    .unwrap_or(false);
                let target_ids: Vec<String> = match value {
                    "all" => {
                        let mut list = engine
                            
                            .list_history(false, false, None, None)
                            .unwrap_or_default();
                        if include_archived {
                            list.extend(
                                engine
                                    
                                    .list_history(true, false, None, None)
                                    .unwrap_or_default(),
                            );
                        }
                        list.into_iter().map(|h| h.nzo_id).collect()
                    }
                    "failed" => {
                        let mut list = engine
                            
                            .list_history(false, true, None, None)
                            .unwrap_or_default();
                        if include_archived {
                            list.extend(
                                engine
                                    
                                    .list_history(true, true, None, None)
                                    .unwrap_or_default(),
                            );
                        }
                        list.into_iter().map(|h| h.nzo_id).collect()
                    }
                    "completed" => {
                        let mut list = engine
                            
                            .list_history(false, false, None, None)
                            .unwrap_or_default();
                        if include_archived {
                            list.extend(
                                engine
                                    
                                    .list_history(true, false, None, None)
                                    .unwrap_or_default(),
                            );
                        }
                        list.into_iter()
                            .filter(|h| h.status.eq_ignore_ascii_case("completed"))
                            .map(|h| h.nzo_id)
                            .collect()
                    }
                    _ => value
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect(),
                };
                let mut results: Vec<DeleteItemReport> = Vec::with_capacity(target_ids.len());
                let mut failed_ids: Vec<String> = Vec::new();
                let mut errors: Vec<String> = Vec::new();
                for id in target_ids {
                    match engine.delete_history_item_detailed(&id, del_files) {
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
                                    errors.push(format!("{id}: failed to remove history record"));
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
            "archive" => {
                let ids: Vec<&str> = value
                    .split(',')
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .collect();
                let mut ok = !ids.is_empty();
                for id in ids {
                    ok &= engine.archive_history_item(id, true).unwrap_or(false);
                }
                return (StatusCode::OK, json!({ "status": ok }));
            }
            "unarchive" => {
                let ids: Vec<&str> = value
                    .split(',')
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .collect();
                let mut ok = !ids.is_empty();
                for id in ids {
                    ok &= engine.archive_history_item(id, false).unwrap_or(false);
                }
                return (StatusCode::OK, json!({ "status": ok }));
            }
            _ => {}
        }
    }

    let archived = params
        .get("archive")
        .map(|s| s == "1" || s.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let failed_only = params
        .get("failed_only")
        .map(|s| s == "1" || s.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let completed_only = params
        .get("completed_only")
        .map(|s| s == "1" || s.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let cat = params.get("cat").map(|s| s.as_str()).filter(|s| !s.is_empty() && *s != "*");
    let search = params.get("search").map(|s| s.as_str()).filter(|s| !s.trim().is_empty());

    let all_in_view = if sabconnect_history && archived {
        engine.list_all_history()
    } else {
        engine.list_history(archived, false, None, None)
    }
    .unwrap_or_default();
    let total_unfiltered = all_in_view.len();
    let mut items = all_in_view;
    if failed_only {
        items.retain(|h| h.status.eq_ignore_ascii_case("failed"));
    } else if completed_only {
        items.retain(|h| h.status.eq_ignore_ascii_case("completed"));
    }
    if let Some(c) = cat {
        let cats: Vec<String> = c
            .split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        items.retain(|h| cats.iter().any(|cc| h.category.eq_ignore_ascii_case(cc)));
    }
    if let Some(q) = search {
        items.retain(|h| web_api::matches_history_search(h, q));
    }
    let total = items.len();
    let now_ts = jiff::Timestamp::now().as_second();
    let day_cutoff = now_ts.saturating_sub(86_400);
    let week_cutoff = now_ts.saturating_sub(7 * 86_400);
    let month_cutoff = now_ts.saturating_sub(30 * 86_400);
    let mut day_bytes = 0u64;
    let mut week_bytes = 0u64;
    let mut month_bytes = 0u64;
    let mut total_bytes = 0u64;
    let mut last_history_update = 0i64;
    for item in &items {
        total_bytes = total_bytes.saturating_add(item.bytes);
        if item.completed >= day_cutoff {
            day_bytes = day_bytes.saturating_add(item.bytes);
        }
        if item.completed >= week_cutoff {
            week_bytes = week_bytes.saturating_add(item.bytes);
        }
        if item.completed >= month_cutoff {
            month_bytes = month_bytes.saturating_add(item.bytes);
        }
        if item.completed > last_history_update {
            last_history_update = item.completed;
        }
    }

    let ppslots = engine
        
        .list_active_jobs()
        .unwrap_or_default()
        .iter()
        .filter(|j| j.status.is_postproc())
        .count();

    let start: usize = params
        .get("start")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let limit: usize = params
        .get("limit")
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&l| l > 0)
        .unwrap_or(usize::MAX);

    // explicitly omit deprecated fields `completeness`, `meta`, `series`, `id`, `script_log`
    let slots: Vec<Value> = items
        .iter()
        .skip(start)
        .take(limit)
        .map(|h| history_to_slot(engine, h))
        .collect();

    (
        StatusCode::OK,
        json!({
            "history": {
                "version": API_VERSION,
                "noofslots": total,
                "noofslots_total": total_unfiltered,
                "ppslots": ppslots,
                "day_size": format_short_bytes(day_bytes),
                "week_size": format_short_bytes(week_bytes),
                "month_size": format_short_bytes(month_bytes),
                "total_size": format_short_bytes(total_bytes),
                "total_bytes": total_bytes,
                "last_history_update": last_history_update,
                "slots": slots,
            }
        }),
    )
}

/// Serialize a `HistoryRecord` to the public API schema:
/// omits deprecated fields `completeness`, `meta`, `series`, `id`, `script_log`.
fn history_to_slot(engine: &NzbEngine, h: &HistoryRecord) -> Value {
    let script_line = engine
        
        .get_last_script_line(&h.nzo_id)
        .unwrap_or_default();
    let time_added = h
        .completed
        .saturating_sub((h.download_time.saturating_add(h.postproc_time)) as i64);
    let safe_stage_log: Vec<StageLogEntry> = h
        .stage_log
        .iter()
        .map(|entry| StageLogEntry {
            name: entry.name.clone(),
            actions: entry
                .actions
                .iter()
                .map(|a| redact_urls_in_text(a))
                .collect(),
        })
        .collect();
    json!({
        "nzo_id": h.nzo_id,
        "name": h.name,
        "nzb_name": h.nzb_name,
        "category": h.category,
        "pp": h.pp,
        "script": h.script,
        "report": "",
        "url": h.failure_url.as_deref().map(redact_url_secrets),
        "url_info": "",
        "status": h.status,
        "fail_message": redact_urls_in_text(&h.fail_message),
        "bytes": h.bytes,
        "downloaded": h.bytes,
        "size": format_mb(h.bytes),
        "storage": h.storage,
        "path": h.path,
        "script_line": script_line,
        "action_line": "",
        "completed": h.completed,
        "time_added": time_added,
        "time_added_estimated": true,
        "download_time": h.download_time,
        "postproc_time": h.postproc_time,
        "md5sum": h.content_hash,
        "password": h.password,
        "duplicate_key": Value::Null,
        "archive": h.archived,
        "loaded": false,
        "retry": h.retry_count > 0,
        "stage_log": safe_stage_log,
    })
}

pub(super) fn handle_retry(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
    uploaded: Option<(String, Vec<u8>)>,
) -> (StatusCode, Value) {
    let Some(nzo_id) = params.get("value").filter(|s| !s.is_empty()) else {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing 'value' nzo_id" }),
        );
    };
    let password = params.get("password").cloned().filter(|s| !s.is_empty());
    let nzb_bytes = uploaded.as_ref().map(|(_, b)| b.as_slice());
    match engine.retry_job(nzo_id, nzb_bytes, password) {
        Ok(ok) => (StatusCode::OK, json!({ "status": ok })),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": e.to_string() }),
        ),
    }
}

/// `scriptlog` endpoint returning persisted script execution logs.
pub(super) fn handle_scriptlog(engine: &NzbEngine, params: &HashMap<String, String>) -> (StatusCode, Value) {
    let nzo_id = params
        .get("name")
        .or_else(|| params.get("value"))
        .map(|s| s.as_str())
        .unwrap_or("");
    let logs = engine.get_script_logs(nzo_id).unwrap_or_default();
    let combined: String = logs
        .iter()
        .map(|l| format!("[{}:{}] (exit={})\n{}", l.stage, l.script_name, l.exit_code, l.output))
        .collect::<Vec<_>>()
        .join("\n---\n");
    (
        StatusCode::OK,
        json!({
            "scriptlog": combined,
            "entries": logs,
        }),
    )
}
