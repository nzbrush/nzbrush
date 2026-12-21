use super::queue::is_password_failure_message;
use super::{format_mb, format_short_bytes, run_batch_delete, run_blocking_api, API_VERSION};
use crate::web_api;
use axum::http::StatusCode;
use nzbrush_core::config::{collect_config_secrets, redact_url_secrets, scrub_secrets_in_text};
use nzbrush_core::is_secret_ref;
use nzbrush_core::state::{HistoryFilter, HistoryRecord, StageLogEntry};
use nzbrush_engine::engine::{ActiveHistoryRow, NzbEngine, PreQueueBlock, RetryOutcome};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;

pub(super) async fn handle_warnings(
    engine: Arc<NzbEngine>,
    params: HashMap<String, String>,
) -> (StatusCode, Value) {
    run_blocking_api("warnings", move || handle_warnings_sync(&engine, &params)).await
}

fn handle_warnings_sync(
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
    let secrets = collect_config_secrets(&engine.config_snapshot());
    let warnings: Vec<_> = engine
        .list_warnings()
        .unwrap_or_default()
        .into_iter()
        .map(|mut w| {
            w.text = scrub_secrets_in_text(&w.text, &secrets);
            w
        })
        .collect();
    (StatusCode::OK, json!({ "warnings": warnings }))
}

pub(super) async fn handle_history(
    engine: Arc<NzbEngine>,
    params: HashMap<String, String>,
    sabconnect_history: bool,
) -> (StatusCode, Value) {
    run_blocking_api("history", move || {
        handle_history_sync(&engine, &params, sabconnect_history)
    })
    .await
}

fn handle_history_sync(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
    sabconnect_history: bool,
) -> (StatusCode, Value) {
    if let Some(action) = params.get("name").map(|s| s.to_ascii_lowercase()) {
        let value = params.get("value").map(|s| s.as_str()).unwrap_or("");
        match action.as_str() {
            "mark_as_completed" => {
                let ids: Vec<_> = value
                    .split(',')
                    .map(str::trim)
                    .filter(|id| !id.is_empty())
                    .collect();
                if ids.is_empty() {
                    return (StatusCode::OK, json!({"status": false}));
                }
                return match engine.mark_history_completed(&ids) {
                    Ok((updated, skipped)) => (
                        StatusCode::OK,
                        json!({
                            "status": skipped == 0, "updated": updated, "skipped": skipped
                        }),
                    ),
                    Err(_) => (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        json!({"status":false, "error":"Failed to update history"}),
                    ),
                };
            }
            "delete" => {
                let del_files = params
                    .get("del_files")
                    .map(|s| s == "1" || s.eq_ignore_ascii_case("true"))
                    .unwrap_or(false);
                let include_archived = params
                    .get("archive")
                    .map(|s| s == "1" || s.eq_ignore_ascii_case("true"))
                    .unwrap_or(false);
                let archived_only =
                    include_archived && params.get("archived_only").is_some_and(|v| v == "1");
                let load_hist = |failed_only: bool| {
                    let mut list = engine
                        .list_history(archived_only, failed_only, None, None)
                        .unwrap_or_default();
                    if include_archived && !archived_only {
                        list.extend(
                            engine
                                .list_history(true, failed_only, None, None)
                                .unwrap_or_default(),
                        );
                    }
                    list
                };
                let target_ids: Vec<String> = match value {
                    "all" => load_hist(false).into_iter().map(|h| h.nzo_id).collect(),
                    "failed" => load_hist(true).into_iter().map(|h| h.nzo_id).collect(),
                    "completed" => load_hist(false)
                        .into_iter()
                        .filter(|h| h.status.eq_ignore_ascii_case("completed"))
                        .map(|h| h.nzo_id)
                        .collect(),
                    _ => value
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect(),
                };
                // Explicit file removal and archived purges must remain destructive only
                // when requested. Ordinary deletes follow the administrator's preference.
                let permanent = match params.get("permanent") {
                    None => engine.config_snapshot().disable_archive,
                    Some(v) => match web_api::parse_bool_opt(Some(v)) {
                        Some(v) => v,
                        None => {
                            return (
                                StatusCode::BAD_REQUEST,
                                json!({"status":false,"error":"Invalid permanent flag"}),
                            )
                        }
                    },
                };
                if !permanent && !del_files && !include_archived {
                    let mut failed = Vec::new();
                    let explicit = !matches!(value, "all" | "failed" | "completed")
                        && !params.contains_key("permanent");
                    let mut removed = 0;
                    let mut seen = std::collections::HashSet::new();
                    for id in target_ids {
                        if !seen.insert(id.clone()) {
                            continue;
                        }
                        if explicit
                            && engine
                                .get_history_item(&id)
                                .ok()
                                .flatten()
                                .is_some_and(|row| row.archived)
                        {
                            if engine
                                .delete_history_item_detailed(&id, false)
                                .is_ok_and(|r| r.record_removed)
                            {
                                removed += 1;
                            } else {
                                failed.push(id);
                            }
                        } else if !engine.archive_history_item(&id, true).unwrap_or(false) {
                            failed.push(id);
                        }
                    }
                    return (
                        StatusCode::OK,
                        json!({"status":failed.is_empty(),"archived":seen.len()-failed.len()-removed,"removed":removed,"failed_ids":failed,"del_files":false}),
                    );
                }
                return (
                    StatusCode::OK,
                    run_batch_delete(target_ids, del_files, "history", |id, df| {
                        engine.delete_history_item_detailed(id, df)
                    }),
                );
            }
            "archive" | "unarchive" => {
                let archive = action == "archive";
                let ids: Vec<&str> = value
                    .split(',')
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .collect();
                let mut ok = !ids.is_empty();
                for id in ids {
                    ok &= engine.archive_history_item(id, archive).unwrap_or(false);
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
    let mut statuses = list_param("status");
    let cats: Option<Vec<String>> = params
        .get("cat")
        .map(|c| {
            c.split(',')
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty() && s != "*")
                .collect::<Vec<_>>()
        })
        .filter(|v| !v.is_empty());
    if failed_only {
        statuses = Some(match statuses {
            Some(mut values) => {
                values.retain(|v| v.eq_ignore_ascii_case("failed"));
                values
            }
            None => vec!["failed".to_owned()],
        });
    }
    if completed_only {
        statuses = Some(match statuses {
            Some(mut values) => {
                values.retain(|v| v.eq_ignore_ascii_case("completed"));
                values
            }
            None => vec!["completed".to_owned()],
        });
    }
    let mut filter = HistoryFilter {
        categories: cats,
        statuses,
        ids: nzo_ids,
        ..Default::default()
    };
    if let Some(query) = search {
        web_api::refine_history_search(&mut filter, query);
    }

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
    let active_ids: Vec<String> = active_rows
        .iter()
        .map(|r| r.record.nzo_id.clone())
        .collect();
    let active_total = active_rows.len();
    let active: Vec<ActiveHistoryRow> = active_rows
        .into_iter()
        .filter(|r| filter.matches(&r.record))
        .collect();
    let ppslots = active.len();
    let active_page: Vec<&ActiveHistoryRow> = active.iter().skip(start).take(limit).collect();
    let final_start = start.saturating_sub(active.len());
    let final_limit = limit.saturating_sub(active_page.len());

    let now = jiff::Timestamp::now().as_second();
    let scope = (!(sabconnect_history && archived)).then_some(archived);
    // Active attempts take precedence even if their stale terminal row matches a filter.
    let page = match engine.history_page(scope, &filter, &active_ids, final_start, final_limit, now)
    {
        Ok(page) => page,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "status": false, "error": e.to_string() }),
            );
        }
    };
    let totals = page.totals;
    let final_unfiltered = page.unfiltered;
    let items = page.rows;

    // explicitly omit deprecated fields `completeness`, `meta`, `series`, `id`, `script_log`
    let winners = engine.winning_candidates().unwrap_or_default();
    let slots: Vec<Value> = active_page
        .iter()
        .map(|row| {
            let mut slot = history_to_slot(engine, &row.record, Some(row.time_added));
            slot["loaded"] = json!(row.running);
            slot["retry"] = json!(false);
            slot["can_repostprocess"] = json!(false);
            slot["needs_password"] = json!(false);
            slot["action_line"] = json!(row.action_line);
            if let Some(progress) = &row.progress {
                slot["postproc_progress"] = json!(progress);
            }
            slot
        })
        .chain(items.iter().map(|h| {
            // The full trace is requested only from the expanded performance view.
            let has_timeline = page.timeline_ids.contains(&h.nzo_id);
            let mut slot = history_to_slot(engine, h, page.added_at.get(&h.nzo_id).copied());
            if winners.contains(&h.nzo_id) {
                slot["can_mark_bad"] = json!(true);
            }
            if has_timeline {
                slot["has_timeline"] = json!(true);
            }
            slot["has_saved_nzb"] = json!(page.saved_nzbs.contains(&h.nzo_id));
            slot
        }))
        .collect();

    (
        StatusCode::OK,
        json!({
            "history": {
                "version": API_VERSION,
                "disable_archive":engine.config_snapshot().disable_archive,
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
fn history_to_slot(engine: &NzbEngine, h: &HistoryRecord, added_at: Option<i64>) -> Value {
    let script_line = engine.get_last_script_line(&h.nzo_id).unwrap_or_default();
    let added_at = added_at.filter(|&t| t > 0 && (h.completed <= 0 || t <= h.completed));
    let time_added = added_at.unwrap_or_else(|| {
        h.completed
            .saturating_sub(h.download_time.saturating_add(h.postproc_time) as i64)
    });
    let secrets = collect_config_secrets(&engine.config_snapshot());
    let safe_stage_log: Vec<StageLogEntry> = h
        .stage_log
        .iter()
        .map(|entry| StageLogEntry {
            name: entry.name.clone(),
            actions: entry
                .actions
                .iter()
                .map(|a| scrub_secrets_in_text(a, &secrets))
                .collect(),
        })
        .collect();
    let safe_url = h
        .failure_url
        .as_deref()
        .filter(|u| !is_secret_ref(u))
        .map(|u| scrub_secrets_in_text(&redact_url_secrets(u), &secrets));
    let retry_avail = h.status == "Failed" && engine.history_retry_available(&h.nzo_id);
    let repostproc_avail = h.status == "Failed" && engine.can_repostprocess_failed_job(&h.nzo_id);
    let needs_password = h.status == "Failed"
        && (repostproc_avail || retry_avail)
        && is_password_failure_message(&h.fail_message);
    let mut slot = json!({
        "nzo_id": h.nzo_id,
        "name": scrub_secrets_in_text(&h.name, &secrets),
        "nzb_name": h.nzb_name,
        "category": h.category,
        "pp": h.pp,
        "script": h.script,
        "report": "",
        "url": safe_url,
        "url_info": "",
        "status": h.status,
        "fail_message": scrub_secrets_in_text(&h.fail_message, &secrets),
        "bytes": h.bytes,
        "downloaded": h.bytes,
        "size": format_mb(h.bytes),
        "storage": h.storage,
        "path": h.path,
        "script_line": script_line,
        "action_line": "",
        "completed": h.completed,
        "time_added": time_added,
        "time_added_estimated": added_at.is_none(),
        "download_time": h.download_time,
        "postproc_time": h.postproc_time,
        "md5sum": h.content_hash,
        "password": h.password,
        "duplicate_key": Value::Null,
        "archive": h.archived,
        "loaded": false,
        "retry": retry_avail,
        "can_repostprocess": repostproc_avail,
        "needs_password": needs_password,
        "stage_log": safe_stage_log,
    });
    if let Some(ref perf) = h.perf_telemetry {
        slot["perf_telemetry"] = serde_json::to_value(perf).unwrap_or(Value::Null);
        slot["postproc_time_ms"] = json!(perf.postproc_total_ms);
        if let Some(ttc) = perf.time_to_complete_ms {
            slot["time_to_complete_ms"] = json!(ttc);
        }
    }
    if let Some(ref timings) = h.stage_timings {
        slot["stage_timings"] = serde_json::to_value(timings).unwrap_or(Value::Null);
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

fn failure_kind(message: &str) -> &'static str {
    let s = message.to_lowercase();
    let has = |keys: &[&str]| keys.iter().any(|k| s.contains(k));
    if has(&["no space", "disk full", "disk space", "os error 28"]) {
        "disk"
    } else if has(&[
        "permission denied",
        "read-only file system",
        "access denied",
    ]) {
        "permission"
    } else if has(&["authentication", "unauthorized", "quota", "forbidden"]) {
        "auth"
    } else if is_password_failure_message(message)
        || has(&["wrong password", "incorrect password", "password required"])
    {
        "password"
    } else if has(&[
        "missing article",
        "missing segment",
        "missing block",
        "not enough recovery",
        "missing volume",
        "missing trailing",
        "article not found",
        "missing parts",
        "missing articles",
    ]) {
        "missing"
    } else if has(&["script"]) {
        "script"
    } else if has(&[
        "timeout",
        "timed out",
        "connection",
        "dns error",
        "tls error",
        "failed to fetch",
    ]) {
        "network"
    } else if has(&[
        "crc",
        "integrity",
        "repair",
        "verification",
        "checksum",
        "par2",
    ]) {
        "verify"
    } else if has(&["unpack", "extract", "archive"]) {
        "archive"
    } else {
        "unknown"
    }
}

fn inspect_inner(engine: &NzbEngine, id: &str, start: u32) -> Option<Value> {
    let h = engine.get_history_item(id).ok()??;
    let (files, more) = engine.published_output_page(id, start).ok()?;
    let secrets = collect_config_secrets(&engine.config_snapshot());
    let files: Vec<_> = files
        .iter()
        .map(|f| scrub_secrets_in_text(f, &secrets))
        .collect();
    let mut data = json!({"status":true,"files":files,"more":more});
    if h.status != "Failed" {
        return Some(data);
    }
    let kind = failure_kind(&h.fail_message);
    let mut plan = "manual";
    let mut retained = 0;
    let mut total = 0;
    if let Some(job) = engine.get_job(id).ok()? {
        if !job.published {
            let complete;
            (retained, total, complete) = engine.retained_download_progress(&job).ok()?;
            if complete && total > 0 && engine.can_repostprocess_failed_job(id) {
                plan = if matches!(kind, "verify" | "missing") {
                    "verify"
                } else {
                    "postproc"
                };
            } else if engine.history_retry_available(id) {
                plan = if retained > 0 { "resume" } else { "restart" };
            }
        }
    } else if engine.history_retry_available(id) {
        plan = "restart";
    }
    data["diagnosis"] = json!({"kind":kind,"plan":plan,"verified":retained,"total":total});
    Some(data)
}

pub(in crate::handlers) fn inspect(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    if params.get("timeline").is_some_and(|v| v == "1") {
        if let Some(perf) = params
            .get("value")
            .and_then(|id| engine.history_timeline(id).ok().flatten())
        {
            let hint = perf
                .likely_pressure()
                .map(|(signal, ms)| json!({"signal":signal,"ms":ms}));
            return (
                StatusCode::OK,
                json!({"status":true,"timeline":perf.timeline,"pressure":hint}),
            );
        }
        return (
            StatusCode::NOT_FOUND,
            json!({"status":false,"error":"History unavailable"}),
        );
    }
    let start = params
        .get("start")
        .and_then(|s| s.parse().ok())
        .unwrap_or_default();
    match params
        .get("value")
        .and_then(|id| inspect_inner(engine, id, start))
    {
        Some(data) => (StatusCode::OK, data),
        None => (
            StatusCode::NOT_FOUND,
            json!({"status":false,"error":"History unavailable"}),
        ),
    }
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
    let smart_postproc = if let Some(expected) = params.get("retry_plan") {
        let worker = engine.clone();
        let id = nzo_id.clone();
        let current = tokio::task::spawn_blocking(move || inspect_inner(&worker, &id, 0))
            .await
            .ok()
            .flatten();
        if uploaded.is_some()
            || !matches!(
                expected.as_str(),
                "postproc" | "verify" | "resume" | "restart"
            )
            || current
                .as_ref()
                .and_then(|v| v["diagnosis"]["plan"].as_str())
                != Some(expected.as_str())
        {
            return (
                StatusCode::CONFLICT,
                json!({"status":false,"error":"Retry plan changed"}),
            );
        }
        matches!(expected.as_str(), "postproc" | "verify")
    } else {
        false
    };
    let postproc_only = smart_postproc
        || web_api::parse_bool_param(params.get("postproc_only"), false)
        || web_api::parse_bool_param(params.get("repostprocess"), false);
    if postproc_only {
        if uploaded.is_some() {
            return (
                StatusCode::BAD_REQUEST,
                json!({
                    "status": false,
                    "error": "Cannot combine postproc_only with an uploaded NZB file"
                }),
            );
        }
        return match engine
            .retry_failed_job_postproc_only_async(nzo_id, password)
            .await
        {
            Ok(RetryOutcome::Started(id)) => {
                (StatusCode::OK, json!({ "status": true, "nzo_id": id }))
            }
            Ok(RetryOutcome::Refused(reason)) => {
                (StatusCode::OK, json!({ "status": false, "error": reason }))
            }
            Err(e) => (
                StatusCode::BAD_REQUEST,
                json!({ "status": false, "error": e.to_string() }),
            ),
        };
    }
    let sup_with_name = uploaded
        .as_ref()
        .map(|(name, b)| (name.as_str(), b.as_slice()));
    // With no job data left (e.g. a failed URL fetch) an uploaded NZB replaces the source
    // rather than replaying the request that failed.
    let has_job = {
        let engine = Arc::clone(engine);
        let nzo_id = nzo_id.to_owned();
        match tokio::task::spawn_blocking(move || matches!(engine.get_job(&nzo_id), Ok(Some(_))))
            .await
        {
            Ok(v) => v,
            Err(err) => {
                tracing::error!(
                    component = "api",
                    operation = "retry_lookup",
                    error = %err,
                    "Blocking API handler task failed"
                );
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({ "status": false, "error": "Internal server error during retry" }),
                );
            }
        }
    };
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
        if has_job {
            let retry_available = {
                let engine = Arc::clone(engine);
                let nzo_id = nzo_id.to_owned();
                match tokio::task::spawn_blocking(move || engine.history_retry_available(&nzo_id))
                    .await
                {
                    Ok(v) => v,
                    Err(err) => {
                        tracing::error!(
                            component = "api",
                            operation = "retry_availability",
                            error = %err,
                            "Blocking API handler task failed"
                        );
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            json!({ "status": false, "error": "Internal server error during retry" }),
                        );
                    }
                }
            };
            if !retry_available {
                outcome = engine
                    .retry_with_replacement_nzb(nzo_id, name, bytes, password)
                    .await;
            }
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
pub(super) async fn handle_scriptlog(
    engine: Arc<NzbEngine>,
    params: HashMap<String, String>,
) -> (StatusCode, Value) {
    run_blocking_api("scriptlog", move || handle_scriptlog_sync(&engine, &params)).await
}

fn handle_scriptlog_sync(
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

pub(super) async fn export_nzb(
    engine: Arc<NzbEngine>,
    id: String,
    output_fmt: &str,
) -> axum::response::Response {
    use axum::{http::header, response::IntoResponse};
    match tokio::task::spawn_blocking(move || engine.export_history_nzb(&id)).await {
        Ok(Ok(Some(xml))) => (
            [
                (header::CONTENT_TYPE, "application/x-nzb"),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"download.nzb\"",
                ),
                (header::CACHE_CONTROL, "private, no-store"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
            xml,
        )
            .into_response(),
        Ok(Ok(None)) => super::format_api_response(
            StatusCode::NOT_FOUND,
            output_fmt,
            json!({"status":false,"error":"No saved NZB"}),
        ),
        Ok(Err(_)) => super::format_api_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            output_fmt,
            json!({"status":false,"error":"Cannot export NZB"}),
        ),
        Err(err) => {
            tracing::error!(
                component = "api",
                operation = "history_export_nzb",
                error = %err,
                "Blocking API handler task failed"
            );
            super::format_api_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                output_fmt,
                json!({"status":false,"error":"Cannot export NZB"}),
            )
        }
    }
}

pub(super) async fn rerun(engine: &NzbEngine, id: &str) -> (StatusCode, Value) {
    match engine.rerun_history(id).await {
        Ok(Some(nzbrush_engine::engine::AddJobOutcome {
            pre_queue_block: Some(block),
            nzo_ids,
            ..
        })) => {
            let (code, message) = match block {
                PreQueueBlock::Rejected => (
                    "pre_queue_rejected",
                    "The pre-queue script rejected this job.",
                ),
                PreQueueBlock::MarkedFailed => (
                    "pre_queue_failed",
                    "The pre-queue script marked this job as failed. See History.",
                ),
            };
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                json!({"status":false,"error":message,"code":code,"nzo_id":nzo_ids.first()}),
            )
        }
        Ok(Some(out)) if out.accepted => (
            StatusCode::OK,
            json!({"status":true,"nzo_id":out.nzo_ids.first()}),
        ),
        Ok(Some(_)) => (
            StatusCode::CONFLICT,
            json!({"status":false,"error":"NZB already queued or history entry unavailable"}),
        ),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            json!({"status":false,"error":"No saved NZB"}),
        ),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"status":false,"error":"Cannot rerun history entry"}),
        ),
    }
}

#[cfg(test)]
#[path = "history_complete_tests.rs"]
mod history_complete_tests;
