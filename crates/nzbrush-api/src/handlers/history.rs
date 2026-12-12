use super::{format_mb, format_short_bytes, API_VERSION};
use crate::web_api;
use axum::http::StatusCode;
use nzbrush_core::config::{redact_url_secrets, redact_urls_in_text};
use nzbrush_core::state::{HistoryRecord, HistoryTotals, StageLogEntry};
use nzbrush_engine::engine::{ActiveHistoryRow, DeleteItemReport, NzbEngine, RetryOutcome};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

pub(super) fn handle_warnings(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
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

    // Read the marker before the rows: a change that lands while this response is being
    // built then shows up as a new marker on the next poll instead of being skipped.
    let update_seq = engine.history_update_seq();
    if params
        .get("last_history_update")
        .and_then(|s| s.trim().parse::<i64>().ok())
        .is_some_and(|seen| seen == update_seq)
    {
        return (StatusCode::OK, json!({ "history": false }));
    }

    let flag = |key: &str| {
        params
            .get(key)
            .map(|s| s == "1" || s.eq_ignore_ascii_case("true"))
            .unwrap_or(false)
    };
    let archived = flag("archive");
    let failed_only = flag("failed_only");
    let completed_only = flag("completed_only");
    let cat = params
        .get("cat")
        .map(|s| s.as_str())
        .filter(|s| !s.is_empty() && *s != "*");
    let search = params
        .get("search")
        .map(|s| s.as_str())
        .filter(|s| !s.trim().is_empty());
    let list_param = |key: &str| -> Option<Vec<String>> {
        params
            .get(key)
            .map(|s| {
                s.split(',')
                    .map(|v| v.trim().to_string())
                    .filter(|v| !v.is_empty())
                    .collect::<Vec<_>>()
            })
            .filter(|v| !v.is_empty())
    };
    let nzo_ids = list_param("nzo_ids");
    let statuses = list_param("status");
    let cats: Option<Vec<String>> = cat.map(|c| {
        c.split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect()
    });
    let matches = |h: &HistoryRecord| {
        (!failed_only || h.status.eq_ignore_ascii_case("failed"))
            && (failed_only || !completed_only || h.status.eq_ignore_ascii_case("completed"))
            && cats
                .as_ref()
                .is_none_or(|cs| cs.iter().any(|c| h.category.eq_ignore_ascii_case(c)))
            && search.is_none_or(|q| web_api::matches_history_search(h, q))
            && nzo_ids.as_ref().is_none_or(|ids| ids.contains(&h.nzo_id))
            && statuses
                .as_ref()
                .is_none_or(|ss| ss.iter().any(|st| h.status.eq_ignore_ascii_case(st)))
    };

    let start: usize = params
        .get("start")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let limit: usize = params
        .get("limit")
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&l| l > 0)
        .unwrap_or(usize::MAX);

    // Jobs that finished their transfer but have not reached a final state are History
    // rows ahead of the final ones. An explicit archive query lists archived rows only;
    // the sabconnect++ archive view is the mixed "everything" list and keeps them.
    let active_rows: Vec<ActiveHistoryRow> = if archived && !sabconnect_history {
        Vec::new()
    } else {
        engine.active_postproc_history().unwrap_or_default()
    };
    let active_ids: HashSet<String> = active_rows
        .iter()
        .map(|r| r.record.nzo_id.clone())
        .collect();
    let active_total = active_rows.len();
    let active: Vec<ActiveHistoryRow> = active_rows
        .into_iter()
        .filter(|r| matches(&r.record))
        .collect();
    let ppslots = active.len();
    let active_page: Vec<&ActiveHistoryRow> = active.iter().skip(start).take(limit).collect();
    let final_start = start.saturating_sub(active.len());
    let final_limit = limit.saturating_sub(active_page.len());

    let now = jiff::Timestamp::now().as_second();
    let unfiltered = !failed_only
        && !completed_only
        && cat.is_none()
        && search.is_none()
        && nzo_ids.is_none()
        && statuses.is_none();
    let (items, totals, final_unfiltered) = if sabconnect_history && unfiltered {
        match engine.recent_history_page(archived, final_start, final_limit, now) {
            Ok((page, totals)) => {
                let count = totals.count;
                (page, totals, count)
            }
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({ "status": false, "error": e.to_string() }),
                );
            }
        }
    } else {
        let all_in_view = if sabconnect_history && archived {
            engine.list_all_history()
        } else {
            engine.list_history(archived, false, None, None)
        }
        .unwrap_or_default();
        let final_unfiltered = all_in_view.len();
        let mut items = all_in_view;
        // One attempt appears once per response: an active row wins over a stale final row.
        items.retain(|h| !active_ids.contains(&h.nzo_id) && matches(h));
        let mut totals = HistoryTotals::default();
        for item in &items {
            totals.record(item.completed, item.bytes, now);
        }
        let page = items
            .into_iter()
            .skip(final_start)
            .take(final_limit)
            .collect();
        (page, totals, final_unfiltered)
    };

    // explicitly omit deprecated fields `completeness`, `meta`, `series`, `id`, `script_log`
    let slots: Vec<Value> = active_page
        .iter()
        .map(|row| {
            let mut slot = history_to_slot(engine, &row.record);
            slot["loaded"] = json!(row.running);
            slot["retry"] = json!(false);
            slot["action_line"] = json!(row.action_line);
            slot["time_added"] = json!(row.time_added);
            slot["time_added_estimated"] = json!(false);
            slot
        })
        .chain(items.iter().map(|h| history_to_slot(engine, h)))
        .collect();

    (
        StatusCode::OK,
        json!({
            "history": {
                "version": API_VERSION,
                "noofslots": totals.count + ppslots,
                "noofslots_total": final_unfiltered + active_total,
                "ppslots": ppslots,
                "day_size": format_short_bytes(totals.day_bytes),
                "week_size": format_short_bytes(totals.week_bytes),
                "month_size": format_short_bytes(totals.month_bytes),
                "total_size": format_short_bytes(totals.bytes),
                "total_bytes": totals.bytes,
                "last_history_update": update_seq,
                "slots": slots,
            }
        }),
    )
}

/// Serialize a `HistoryRecord` to the public API schema:
/// omits deprecated fields `completeness`, `meta`, `series`, `id`, `script_log`.
fn history_to_slot(engine: &NzbEngine, h: &HistoryRecord) -> Value {
    let script_line = engine.get_last_script_line(&h.nzo_id).unwrap_or_default();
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
    let mut slot = json!({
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
        "retry": h.status == "Failed" && engine.history_retry_available(&h.nzo_id),
        "stage_log": safe_stage_log,
    });
    if let Some(ref perf) = h.perf_telemetry {
        slot["perf_telemetry"] = serde_json::to_value(perf).unwrap_or(Value::Null);
        slot["postproc_time_ms"] = json!(perf.postproc_total_ms);
        if let Some(ttc) = perf.time_to_complete_ms {
            slot["time_to_complete_ms"] = json!(ttc);
        }
    }
    slot
}

/// `retry`: answers `{"status": true, "nzo_id": NEW}` with the attempt to follow, or
/// `{"status": false, "error": ...}` when there is nothing to retry. A failed row with no
/// job data or replayable request left can still be retried by uploading its NZB.
/// API `cancel_pp`: abort the running post-processing of the comma-separated `value` IDs.
/// Lists the IDs that are post-processing jobs, or reports "item does not exist" when none is.
pub(super) fn handle_cancel_pp(
    engine: &Arc<NzbEngine>,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let ids: Vec<&str> = params
        .get("value")
        .map(|v| {
            v.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let cancelled: Vec<&str> = ids
        .into_iter()
        .filter(|id| engine.cancel_postproc(id))
        .collect();
    if cancelled.is_empty() {
        return (
            StatusCode::OK,
            json!({ "status": false, "error": "item does not exist" }),
        );
    }
    (
        StatusCode::OK,
        json!({ "status": true, "nzo_ids": cancelled }),
    )
}

pub(super) async fn handle_retry(
    engine: &Arc<NzbEngine>,
    params: &HashMap<String, String>,
    uploaded: Option<(String, Vec<u8>)>,
) -> (StatusCode, Value) {
    let Some(nzo_id) = params.get("value").filter(|s| !s.is_empty()) else {
        return (
            StatusCode::OK,
            json!({ "status": false, "error": "item does not exist" }),
        );
    };
    let password = params.get("password").cloned().filter(|s| !s.is_empty());
    let sup_with_name = uploaded
        .as_ref()
        .map(|(name, b)| (name.as_str(), b.as_slice()));
    // With no job data left (e.g. a failed URL fetch) an uploaded NZB replaces the source
    // rather than replaying the request that failed.
    let has_job = matches!(engine.get_job(nzo_id), Ok(Some(_)));
    let mut outcome = match &uploaded {
        Some((name, bytes)) if !has_job => {
            engine
                .retry_with_replacement_nzb(nzo_id, name, bytes, password.clone())
                .await
        }
        _ => {
            engine
                .retry_job_with_filename_async(nzo_id, sup_with_name, password.clone())
                .await
        }
    };
    if let (Ok(RetryOutcome::Refused(_)), Some((name, bytes))) = (&outcome, &uploaded) {
        if has_job && !engine.history_retry_available(nzo_id) {
            outcome = engine
                .retry_with_replacement_nzb(nzo_id, name, bytes, password)
                .await;
        }
    }
    match outcome {
        Ok(RetryOutcome::Started(id)) => (StatusCode::OK, json!({ "status": true, "nzo_id": id })),
        Ok(RetryOutcome::Refused(reason)) => {
            (StatusCode::OK, json!({ "status": false, "error": reason }))
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": e.to_string() }),
        ),
    }
}

/// `scriptlog` endpoint returning persisted script execution logs.
pub(super) fn handle_scriptlog(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let nzo_id = params
        .get("name")
        .or_else(|| params.get("value"))
        .map(|s| s.as_str())
        .unwrap_or("");
    let logs = engine.get_script_logs(nzo_id).unwrap_or_default();
    let combined: String = logs
        .iter()
        .map(|l| {
            format!(
                "[{}:{}] (exit={})\n{}",
                l.stage, l.script_name, l.exit_code, l.output
            )
        })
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
