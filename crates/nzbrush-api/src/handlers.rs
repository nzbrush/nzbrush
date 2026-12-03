use crate::auth::{authorize_api_call, evaluate_key, resolve_client_access, KeyScope};
use crate::format::format_api_response;
use axum::extract::{ConnectInfo, Multipart, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use nzbrush_core::config::{PostProcessLevel, Priority};
use nzbrush_core::state::{HistoryRecord, JobRecord};
use nzbrush_engine::engine::{AddJobOptions, NzbEngine};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

pub const API_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Unified GET `/api` handler.
pub async fn api_get_handler(
    State(engine): State<Arc<NzbEngine>>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    dispatch_api(
        engine,
        connect_info.map(|c| c.0),
        headers,
        params,
        None,
    )
    .await
}

/// Unified POST `/api` handler supporting `multipart/form-data` uploads (`name` & `nzbfile`)
/// and URL-encoded form submissions.
pub async fn api_post_handler(
    State(engine): State<Arc<NzbEngine>>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    Query(mut params): Query<HashMap<String, String>>,
    mut multipart: Multipart,
) -> Response {
    let mut uploaded: Option<(String, Vec<u8>)> = None;

    while let Ok(Some(field)) = multipart.next_field().await {
        let field_name = field.name().unwrap_or("").to_string();
        let file_name = field.file_name().map(String::from);
        let is_file_field = file_name.is_some()
            || field_name.eq_ignore_ascii_case("nzbfile")
            || (field_name.eq_ignore_ascii_case("name")
                && params.get("mode").map(|m| m == "addfile" || m == "retry").unwrap_or(false));

        if is_file_field {
            if let Ok(bytes) = field.bytes().await {
                if !bytes.is_empty() {
                    let fname = file_name.unwrap_or_else(|| "upload.nzb".to_string());
                    uploaded = Some((fname, bytes.to_vec()));
                    continue;
                }
            }
        } else if let Ok(text) = field.text().await {
            params.insert(field_name, text);
        }
    }

    dispatch_api(
        engine,
        connect_info.map(|c| c.0),
        headers,
        params,
        uploaded,
    )
    .await
}

async fn dispatch_api(
    engine: Arc<NzbEngine>,
    peer: Option<SocketAddr>,
    headers: HeaderMap,
    params: HashMap<String, String>,
    uploaded: Option<(String, Vec<u8>)>,
) -> Response {
    let output_fmt = params
        .get("output")
        .map(|s| s.as_str())
        .unwrap_or("json");
    let mode = params
        .get("mode")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    let cfg = engine.config_snapshot();
    let client = resolve_client_access(&cfg, peer, &headers);
    let provided_key = params
        .get("apikey")
        .map(|s| s.as_str())
        .or_else(|| headers.get("x-api-key").and_then(|v| v.to_str().ok()));
    let scope = evaluate_key(&cfg, provided_key);

    if let Err(err_msg) = authorize_api_call(&cfg, &mode, scope, &client) {
        let code = if matches!(scope, KeyScope::None | KeyScope::Invalid) {
            StatusCode::UNAUTHORIZED
        } else {
            StatusCode::FORBIDDEN
        };
        return format_api_response(
            code,
            output_fmt,
            json!({
                "status": false,
                "error": err_msg,
            }),
        );
    }

    let (status, payload) = match mode.as_str() {
        "version" => (StatusCode::OK, json!({ "version": API_VERSION })),
        "auth" => (
            StatusCode::OK,
            json!({
                "auth": "apikey",
                "client_local": client.is_local,
                "via_trusted_proxy": client.via_trusted_proxy,
            }),
        ),
        "addfile" => handle_addfile(&engine, &params, uploaded).await,
        "addurl" => handle_addurl(&engine, &params).await,
        "addlocalfile" => handle_addlocalfile(&engine, &params).await,
        "queue" => handle_queue(&engine, &params).await,
        "get_files" => handle_get_files(&engine, &params),
        "switch" => handle_switch(&engine, &params),
        "pause" => {
            engine.pause_global(Some("API pause".into())).await;
            (StatusCode::OK, json!({ "status": true }))
        }
        "resume" => {
            engine.resume_global().await;
            (StatusCode::OK, json!({ "status": true }))
        }
        "pause_pp" => {
            engine.pause_pp();
            (StatusCode::OK, json!({ "status": true }))
        }
        "resume_pp" => {
            engine.resume_pp();
            (StatusCode::OK, json!({ "status": true }))
        }
        "history" => handle_history(&engine, &params),
        "retry" => handle_retry(&engine, &params, uploaded),
        "retry_all" => match engine.retry_all_failed() {
            Ok(ids) => (StatusCode::OK, json!({ "status": true, "nzo_ids": ids })),
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "status": false, "error": e.to_string() }),
            ),
        },
        "scriptlog" => handle_scriptlog(&engine, &params),
        "status" | "fullstatus" => handle_status(&engine, mode == "fullstatus"),
        "server_stats" => handle_server_stats(&engine),
        "get_cats" => {
            let cats: Vec<String> = cfg.categories.iter().map(|c| c.name.clone()).collect();
            (StatusCode::OK, json!({ "categories": cats }))
        }
        "get_scripts" => {
            let scripts = list_scripts(&cfg);
            (StatusCode::OK, json!({ "scripts": scripts }))
        }
        "get_config" => handle_get_config(&cfg),
        "set_config" | "config" => handle_set_config(&engine, &params),
        "queue_repair" => match engine.queue_repair() {
            Ok(rep) => (StatusCode::OK, json!({ "status": true, "report": rep })),
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "status": false, "error": e.to_string() }),
            ),
        },
        "restart" => {
            engine.request_restart();
            (StatusCode::OK, json!({ "status": true }))
        }
        "rss_now" => match engine.poll_rss(false).await {
            Ok(rep) => (StatusCode::OK, json!({ "status": true, "report": rep })),
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "status": false, "error": e.to_string() }),
            ),
        },
        "watched_now" => match engine.scan_watch_dir(false).await {
            Ok(rep) => (StatusCode::OK, json!({ "status": true, "report": rep })),
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "status": false, "error": e.to_string() }),
            ),
        },
        "search_indexers" => {
            let q = params.get("q").map(|s| s.as_str()).unwrap_or("");
            let cat = params.get("cat").map(|s| s.as_str());
            let offset = params
                .get("offset")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let limit = params
                .get("limit")
                .and_then(|s| s.parse().ok())
                .unwrap_or(50);
            let res = engine.search_indexers(q, cat, offset, limit).await;
            (StatusCode::OK, json!({ "status": true, "search": res }))
        }
        "backup" => {
            let dest = params
                .get("value")
                .map(PathBuf::from)
                .unwrap_or_else(|| cfg.admin_dir.join("manual_backup.db"));
            match engine.store.backup_to(&dest) {
                Ok(()) => (
                    StatusCode::OK,
                    json!({ "status": true, "path": dest.to_string_lossy() }),
                ),
                Err(e) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({ "status": false, "error": e.to_string() }),
                ),
            }
        }
        "restore" => {
            let src = params
                .get("value")
                .map(PathBuf::from)
                .unwrap_or_else(|| cfg.admin_dir.join("manual_backup.db"));
            match engine.store.restore_from(&src) {
                Ok(()) => (StatusCode::OK, json!({ "status": true })),
                Err(e) => (
                    StatusCode::BAD_REQUEST,
                    json!({ "status": false, "error": e.to_string() }),
                ),
            }
        }
        _ => (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": format!("not implemented: '{mode}'") }),
        ),
    };

    format_api_response(status, output_fmt, payload)
}

fn parse_add_opts(params: &HashMap<String, String>, kind: &str, origin: &str) -> AddJobOptions {
    AddJobOptions {
        name: params.get("nzbname").cloned().filter(|s| !s.is_empty()),
        category: params.get("cat").cloned().filter(|s| !s.is_empty()),
        priority: params
            .get("priority")
            .and_then(|s| s.parse::<i32>().ok())
            .and_then(Priority::from_i32),
        pp: params
            .get("pp")
            .and_then(|s| s.parse::<i32>().ok())
            .and_then(PostProcessLevel::from_i32),
        script: params.get("script").cloned().filter(|s| !s.is_empty()),
        password: params.get("password").cloned().filter(|s| !s.is_empty()),
        source_kind: kind.to_string(),
        source_origin: origin.to_string(),
        ..Default::default()
    }
}

async fn handle_addfile(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
    uploaded: Option<(String, Vec<u8>)>,
) -> (StatusCode, Value) {
    let Some((fname, bytes)) = uploaded else {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing multipart NZB file (name or nzbfile)" }),
        );
    };
    let opts = parse_add_opts(params, "upload", &fname);
    match engine.add_nzb_bytes(&fname, &bytes, opts).await {
        Ok(out) => (
            StatusCode::OK,
            json!({
                "status": out.accepted,
                "nzo_ids": out.nzo_ids,
                "warnings": out.warnings,
                "error": out.rejected_reason,
            }),
        ),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "nzo_ids": [], "error": e.to_string() }),
        ),
    }
}

async fn handle_addurl(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let Some(url) = params.get("name").filter(|s| !s.trim().is_empty()) else {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing 'name' URL parameter" }),
        );
    };
    let opts = parse_add_opts(params, "url", url);
    match engine.add_nzb_url(url, opts).await {
        Ok(out) => (
            StatusCode::OK,
            json!({
                "status": out.accepted,
                "nzo_ids": out.nzo_ids,
                "warnings": out.warnings,
                "error": out.rejected_reason,
            }),
        ),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "nzo_ids": [], "error": e.to_string() }),
        ),
    }
}

async fn handle_addlocalfile(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let Some(path_str) = params.get("name").filter(|s| !s.trim().is_empty()) else {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing 'name' local file path" }),
        );
    };
    let opts = parse_add_opts(params, "local", path_str);
    match engine.add_local_file(std::path::Path::new(path_str), opts).await {
        Ok(out) => (
            StatusCode::OK,
            json!({
                "status": out.accepted,
                "nzo_ids": out.nzo_ids,
                "warnings": out.warnings,
                "error": out.rejected_reason,
            }),
        ),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "nzo_ids": [], "error": e.to_string() }),
        ),
    }
}

async fn handle_queue(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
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
                    ok &= engine.resume_job(id).unwrap_or(false);
                }
                return (StatusCode::OK, json!({ "status": ok }));
            }
            "delete" => {
                let del_files = params
                    .get("del_files")
                    .map(|s| s == "1" || s.eq_ignore_ascii_case("true"))
                    .unwrap_or(false);
                if value == "all" {
                    if let Ok(jobs) = engine.store.list_active_jobs() {
                        for j in jobs {
                            let _ = engine.delete_job(&j.nzo_id, del_files);
                        }
                    }
                    return (StatusCode::OK, json!({ "status": true }));
                }
                let mut ok = !ids.is_empty();
                for id in ids {
                    ok &= engine.delete_job(id, del_files).unwrap_or(false);
                }
                return (StatusCode::OK, json!({ "status": ok }));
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
                let Some(pp) = value2.parse::<i32>().ok().and_then(PostProcessLevel::from_i32) else {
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
                let ok = engine
                    .change_job_options(value, Some(value2.to_string()), None, None, None)
                    .unwrap_or(false);
                return (StatusCode::OK, json!({ "status": ok }));
            }
            "delete_nzf" => {
                let ok = value2
                    .parse::<usize>()
                    .ok()
                    .map(|idx| engine.delete_job_file(value, idx).unwrap_or(false))
                    .unwrap_or(false);
                return (StatusCode::OK, json!({ "status": ok }));
            }
            _ => {}
        }
    }

    let mut jobs = engine.store.list_active_jobs().unwrap_or_default();
    if let Some(cat) = params.get("cat").filter(|s| !s.is_empty() && *s != "*") {
        jobs.retain(|j| j.category.eq_ignore_ascii_case(cat));
    }
    if let Some(q) = params.get("search").filter(|s| !s.is_empty()) {
        let ql = q.to_ascii_lowercase();
        jobs.retain(|j| j.name.to_ascii_lowercase().contains(&ql));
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
        .unwrap_or(usize::MAX);

    let paged: Vec<Value> = jobs
        .iter()
        .enumerate()
        .skip(start)
        .take(limit)
        .map(|(idx, j)| job_to_queue_slot(idx, j))
        .collect();

    let diag = engine.diagnostics();
    (
        StatusCode::OK,
        json!({
            "queue": {
                "version": API_VERSION,
                "status": if diag.global_paused { "Paused" } else if total_slots == 0 { "Idle" } else { "Downloading" },
                "paused": diag.global_paused,
                "paused_all": diag.global_paused,
                "pp_paused": diag.pp_paused,
                "speedlimit": diag.bandwidth_limit_bps.to_string(),
                "speedlimit_abs": diag.bandwidth_limit_bps.to_string(),
                "kbpersec": "0.00",
                "size": format_mb(total_bytes),
                "sizeleft": format_mb(left_bytes),
                "mb": format!("{:.2}", total_bytes as f64 / 1_048_576.0),
                "mbleft": format!("{:.2}", left_bytes as f64 / 1_048_576.0),
                "noofslots": paged.len(),
                "noofslots_total": total_slots,
                "start": start,
                "limit": if limit == usize::MAX { total_slots } else { limit },
                "slots": paged,
            }
        }),
    )
}

fn job_to_queue_slot(index: usize, j: &JobRecord) -> Value {
    let left = j.bytes_total.saturating_sub(j.bytes_downloaded);
    let pct = if j.bytes_total == 0 {
        0
    } else {
        ((j.bytes_downloaded * 100) / j.bytes_total).min(100)
    };
    json!({
        "index": index,
        "nzo_id": j.nzo_id,
        "filename": j.name,
        "status": j.status.as_str(),
        "cat": j.category,
        "priority": j.priority.label(),
        "pp": j.pp_level.as_i32(),
        "script": j.script,
        "mb": format!("{:.2}", j.bytes_total as f64 / 1_048_576.0),
        "mbleft": format!("{:.2}", left as f64 / 1_048_576.0),
        "percentage": pct.to_string(),
        "size": format_mb(j.bytes_total),
        "sizeleft": format_mb(left),
        "timeleft": "0:00:00",
        "recovered_incomplete": j.recovered_incomplete,
        "recovered_files": j.recovered_files,
        "recovered_segments": j.recovered_segments,
    })
}

fn handle_get_files(engine: &NzbEngine, params: &HashMap<String, String>) -> (StatusCode, Value) {
    let Some(nzo_id) = params.get("value").filter(|s| !s.is_empty()) else {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing 'value' nzo_id" }),
        );
    };
    let files = engine.store.get_job_files(nzo_id).unwrap_or_default();
    let list: Vec<Value> = files
        .into_iter()
        .filter(|f| !f.deleted)
        .map(|f| {
            json!({
                "id": f.file_index,
                "nzf_id": format!("{}_{}", f.nzo_id, f.file_index),
                "filename": f.filename,
                "status": if f.completed { "finished" } else { "active" },
                "bytes": f.declared_bytes,
                "mb": format!("{:.2}", f.declared_bytes as f64 / 1_048_576.0),
                "is_par2": f.is_par2,
            })
        })
        .collect();
    (StatusCode::OK, json!({ "files": list }))
}

fn handle_switch(engine: &NzbEngine, params: &HashMap<String, String>) -> (StatusCode, Value) {
    let Some(nzo_id) = params.get("value") else {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing 'value' nzo_id" }),
        );
    };
    let Some(pos) = params.get("value2").and_then(|s| s.parse::<usize>().ok()) else {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing or invalid 'value2' target index" }),
        );
    };
    let ok = engine.switch_job_position(nzo_id, pos).unwrap_or(false);
    (
        StatusCode::OK,
        json!({ "status": ok, "result": { "position": pos } }),
    )
}

fn handle_history(engine: &NzbEngine, params: &HashMap<String, String>) -> (StatusCode, Value) {
    if let Some(action) = params.get("name").map(|s| s.to_ascii_lowercase()) {
        let value = params.get("value").map(|s| s.as_str()).unwrap_or("");
        match action.as_str() {
            "delete" => {
                if value == "all" {
                    let _ = engine.store.purge_history();
                    return (StatusCode::OK, json!({ "status": true }));
                }
                let mut ok = true;
                for id in value.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
                    ok &= engine.store.delete_history_item(id).unwrap_or(false);
                }
                return (StatusCode::OK, json!({ "status": ok }));
            }
            "archive" => {
                let ok = engine.store.archive_history_item(value, true).unwrap_or(false);
                return (StatusCode::OK, json!({ "status": ok }));
            }
            "unarchive" => {
                let ok = engine.store.archive_history_item(value, false).unwrap_or(false);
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
    let cat = params.get("cat").map(|s| s.as_str());
    let search = params.get("search").map(|s| s.as_str());

    let items = engine
        .store
        .list_history(archived, failed_only, cat, search)
        .unwrap_or_default();
    let total = items.len();
    let start: usize = params
        .get("start")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let limit: usize = params
        .get("limit")
        .and_then(|s| s.parse().ok())
        .unwrap_or(usize::MAX);

    // explicitly omit deprecated fields `completeness`, `meta`, `series`, `id`, `script_log`
    let slots: Vec<Value> = items
        .iter()
        .skip(start)
        .take(limit)
        .map(history_to_slot)
        .collect();

    (
        StatusCode::OK,
        json!({
            "history": {
                "version": API_VERSION,
                "noofslots": total,
                "slots": slots,
            }
        }),
    )
}

/// Serialize a `HistoryRecord` to the public API schema:
/// omits deprecated fields `completeness`, `meta`, `series`, `id`, `script_log`.
fn history_to_slot(h: &HistoryRecord) -> Value {
    json!({
        "nzo_id": h.nzo_id,
        "name": h.name,
        "nzb_name": h.nzb_name,
        "category": h.category,
        "pp": h.pp,
        "script": h.script,
        "status": h.status,
        "fail_message": h.fail_message,
        "bytes": h.bytes,
        "size": format_mb(h.bytes),
        "storage": h.storage,
        "path": h.path,
        "completed": h.completed,
        "download_time": h.download_time,
        "postproc_time": h.postproc_time,
        "archive": h.archived,
        "retry": h.retry_count,
        "stage_log": h.stage_log,
    })
}

fn handle_retry(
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
fn handle_scriptlog(engine: &NzbEngine, params: &HashMap<String, String>) -> (StatusCode, Value) {
    let nzo_id = params
        .get("name")
        .or_else(|| params.get("value"))
        .map(|s| s.as_str())
        .unwrap_or("");
    let logs = engine.store.get_script_logs(nzo_id).unwrap_or_default();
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

fn handle_status(engine: &NzbEngine, full: bool) -> (StatusCode, Value) {
    let cfg = engine.config_snapshot();
    let diag = engine.diagnostics();
    let active_jobs = engine.store.list_active_jobs().unwrap_or_default();
    let mut obj = json!({
        "version": API_VERSION,
        "paused": diag.global_paused,
        "pp_paused": diag.pp_paused,
        "active_connections": diag.active_connections,
        "queue_count": active_jobs.len(),
        "download_dir": cfg.download_dir.to_string_lossy(),
        "complete_dir": cfg.complete_dir.to_string_lossy(),
        "last_pause_reason": diag.last_pause_reason,
    });
    if full {
        obj["diagnostics"] = serde_json::to_value(&diag).unwrap_or(Value::Null);
        obj["servers"] = serde_json::to_value(engine.pool.all_stats()).unwrap_or(Value::Null);
    }
    (StatusCode::OK, json!({ "status": obj }))
}

/// `server_stats` endpoint exposing per-server byte totals and `articles_failed` counters.
fn handle_server_stats(engine: &NzbEngine) -> (StatusCode, Value) {
    let stats = engine.pool.all_stats();
    let mut servers_map = serde_json::Map::new();
    let mut grand_total = 0u64;
    for s in stats {
        grand_total += s.bytes_total;
        let avail_pct = if s.articles_tried == 0 {
            100.0
        } else {
            ((s.articles_tried.saturating_sub(s.articles_failed)) as f64 / s.articles_tried as f64)
                * 100.0
        };
        servers_map.insert(
            s.server_name.clone(),
            json!({
                "total": s.bytes_total,
                "day": s.bytes_day,
                "week": s.bytes_week,
                "month": s.bytes_month,
                "articles_tried": s.articles_tried,
                "articles_success": s.articles_success,
                "articles_failed": s.articles_failed,
                "availability": (avail_pct * 100.0).round() / 100.0,
                "last_error": s.last_error,
            }),
        );
    }
    (
        StatusCode::OK,
        json!({
            "total": grand_total,
            "day": grand_total,
            "week": grand_total,
            "month": grand_total,
            "servers": servers_map,
        }),
    )
}

fn handle_get_config(cfg: &nzbrush_core::config::Config) -> (StatusCode, Value) {
    // Redact secrets in API config view? Return standard structure with categories/servers/misc
    let cats: Vec<Value> = cfg
        .categories
        .iter()
        .map(|c| {
            json!({
                "name": c.name,
                "order": c.order,
                "pp": c.pp.map(|p| p.as_i32()),
                "script": c.script,
                "dir": c.dir,
                "priority": c.priority.map(|p| p.as_i32()),
                "groups": c.groups,
            })
        })
        .collect();
    let servers: Vec<Value> = cfg
        .servers
        .iter()
        .map(|s| {
            json!({
                "name": s.name,
                "host": s.host,
                "port": s.port,
                "connections": s.connections,
                "priority": s.priority,
                "enabled": s.enabled,
                "required": s.required,
                "optional": s.optional,
                "ssl": s.ssl,
            })
        })
        .collect();
    (
        StatusCode::OK,
        json!({
            "config": {
                "misc": {
                    "download_dir": cfg.download_dir.to_string_lossy(),
                    "complete_dir": cfg.complete_dir.to_string_lossy(),
                    "url_base": cfg.url_base,
                    "allow_incomplete_nzb": cfg.allow_incomplete_nzb,
                    "direct_write": cfg.direct_write,
                    "direct_unpack": cfg.direct_unpack,
                    "bandwidth_limit_bps": cfg.bandwidth_limit_bps,
                    "config_lock": cfg.config_lock,
                },
                "categories": cats,
                "servers": servers,
            }
        }),
    )
}

fn handle_set_config(engine: &NzbEngine, params: &HashMap<String, String>) -> (StatusCode, Value) {
    let keyword = params
        .get("keyword")
        .or_else(|| params.get("name"))
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let value = params.get("value").map(|s| s.as_str()).unwrap_or("");

    match keyword.as_str() {
        "speedlimit" | "bandwidth_limit_bps" => {
            if let Ok(bps) = value.parse::<u64>() {
                engine.set_speed_limit(bps);
                return (StatusCode::OK, json!({ "status": true }));
            }
        }
        "allow_incomplete_nzb" => {
            let b = matches!(value, "1" | "true" | "True");
            engine.update_config(|c| c.allow_incomplete_nzb = b);
            return (StatusCode::OK, json!({ "status": true }));
        }
        "direct_unpack" => {
            let b = matches!(value, "1" | "true" | "True");
            engine.update_config(|c| c.direct_unpack = b);
            return (StatusCode::OK, json!({ "status": true }));
        }
        "direct_write" => {
            let b = matches!(value, "1" | "true" | "True");
            engine.update_config(|c| c.direct_write = b);
            return (StatusCode::OK, json!({ "status": true }));
        }
        "top_only" => {
            let b = matches!(value, "1" | "true" | "True");
            engine.update_config(|c| c.top_only = b);
            return (StatusCode::OK, json!({ "status": true }));
        }
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                json!({ "status": false, "error": format!("Unknown config keyword '{keyword}'") }),
            );
        }
    }

    (
        StatusCode::BAD_REQUEST,
        json!({ "status": false, "error": "Invalid config value" }),
    )
}

fn list_scripts(cfg: &nzbrush_core::config::Config) -> Vec<String> {
    let mut out = vec!["None".to_string()];
    if let Some(ref dir) = cfg.script_dir {
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                if e.path().is_file() {
                    out.push(e.file_name().to_string_lossy().into_owned());
                }
            }
        }
    }
    out.sort();
    out
}

fn format_mb(bytes: u64) -> String {
    let mb = bytes as f64 / 1_048_576.0;
    format!("{mb:.2} MB")
}
