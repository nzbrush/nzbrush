use crate::auth::{authorize_api_call, evaluate_key, resolve_client_access, KeyScope};
use crate::format::format_api_response;
use axum::extract::{ConnectInfo, Multipart, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use nzbrush_core::config::{
    CategoryConfig, PostProcessLevel, Priority, ServerConfig, TlsVerifyLevel,
};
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
        "move_nzf_bulk" => handle_move_nzf_bulk(&engine, &params),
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
        "set_server" => handle_set_server(&engine, &params),
        "del_server" => handle_del_server(&engine, &params),
        "set_category" => handle_set_category(&engine, &params),
        "del_category" => handle_del_category(&engine, &params),
        "get_rss" => (StatusCode::OK, json!({ "status": true, "feeds": cfg.rss_feeds })),
        "get_schedules" => (StatusCode::OK, json!({ "status": true, "schedules": cfg.schedules })),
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
            "pause_all" => {
                engine.pause_global(Some("Queue API pause_all".into())).await;
                return (StatusCode::OK, json!({ "status": true }));
            }
            "resume_all" => {
                engine.resume_global().await;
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
            "move_nzf_bulk" => {
                return handle_move_nzf_bulk(engine, params);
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
        .map(|(idx, j)| job_to_queue_slot(idx, j, engine))
        .collect();

    let cfg_snap = engine.config_snapshot();
    let diag = engine.diagnostics();
    let speedlimit_display = if let Some(p) = cfg_snap.speedlimit_percent {
        p.to_string()
    } else if diag.bandwidth_limit_bps == 0 {
        "0".to_string()
    } else if let Some(pct) = diag
        .bandwidth_limit_bps
        .saturating_mul(100)
        .checked_div(cfg_snap.bandwidth_max_bps)
    {
        pct.to_string()
    } else {
        diag.bandwidth_limit_bps.to_string()
    };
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

    (
        StatusCode::OK,
        json!({
            "queue": {
                "version": API_VERSION,
                "status": if diag.global_paused { "Paused" } else if total_slots == 0 { "Idle" } else { "Downloading" },
                "paused": diag.global_paused,
                "paused_all": diag.global_paused,
                "pp_paused": diag.pp_paused,
                "speedlimit": speedlimit_display,
                "speedlimit_abs": diag.bandwidth_limit_bps.to_string(),
                "bandwidth_max": cfg_snap.bandwidth_max_bps,
                "kbpersec": format!("{kbps:.2}"),
                "speed": format_speed(bps),
                "timeleft": queue_timeleft,
                "eta": eta,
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

fn job_to_queue_slot(index: usize, j: &JobRecord, engine: &NzbEngine) -> Value {
    let left = j.bytes_total.saturating_sub(j.bytes_downloaded);
    let pct = (j.bytes_downloaded * 100)
        .checked_div(j.bytes_total)
        .map_or(0, |v| v.min(100));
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
        "timeleft": engine.format_timeleft(left),
        "recovered_incomplete": j.recovered_incomplete,
        "recovered_files": j.recovered_files,
        "recovered_segments": j.recovered_segments,
    })
}

fn handle_move_nzf_bulk(engine: &NzbEngine, params: &HashMap<String, String>) -> (StatusCode, Value) {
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
        .or_else(|| if !name_is_dir { name_param.map(|_| params.get("name").unwrap()) } else { None })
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

    let size: usize = params
        .get("size")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(1)
        .max(1);

    let ok = engine
        .move_job_files_direction(nzo_id, nzf_ids, direction, size)
        .unwrap_or(false);
    let current_nzf_ids: Vec<String> = engine
        .store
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

fn handle_get_files(engine: &NzbEngine, params: &HashMap<String, String>) -> (StatusCode, Value) {
    let Some(nzo_id) = params.get("value").filter(|s| !s.is_empty()) else {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing 'value' nzo_id" }),
        );
    };
    let job = engine.store.get_job(nzo_id).ok().flatten();
    let now_ts = jiff::Timestamp::now().as_second();
    let job_age = job
        .as_ref()
        .map(|j| format_age_short(now_ts.saturating_sub(j.post_date.unwrap_or(j.created_at))))
        .unwrap_or_else(|| "0s".to_string());

    let files = engine.store.get_job_files(nzo_id).unwrap_or_default();
    let list: Vec<Value> = files
        .into_iter()
        .filter(|f| !f.deleted)
        .map(|f| {
            let bytes_left = if f.completed {
                0u64
            } else {
                let verified_bytes: u64 = engine
                    .store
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
                "bytes": f.declared_bytes,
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

fn handle_switch(engine: &NzbEngine, params: &HashMap<String, String>) -> (StatusCode, Value) {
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
        "kbpersec": format!("{:.2}", diag.current_bytes_per_sec / 1024.0),
        "speed": format_speed(diag.current_bytes_per_sec),
        "expiry_warnings": diag.expiry_warnings,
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
                "ssl_verify": match s.ssl_verify {
                    TlsVerifyLevel::Disabled => 0,
                    TlsVerifyLevel::Minimal => 1,
                    TlsVerifyLevel::Medium => 2,
                    TlsVerifyLevel::Strict => 3,
                },
                "ssl_ciphers": s.ssl_ciphers,
                "expire_date": s.expire_date,
                "retention_days": s.retention_days,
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
        }
        "bandwidth_limit_bps" => {
            let cfg_snap = engine.config_snapshot();
            if let Some((bps, pct)) =
                parse_speed_limit_spec(value, cfg_snap.bandwidth_max_bps, false)
            {
                engine.set_speed_limit_spec(bps, pct);
                return (StatusCode::OK, json!({ "status": true, "speedlimit": bps }));
            }
        }
        "bandwidth_max" | "bandwidth_max_bps" => {
            if let Some((max_bps, _)) = parse_speed_limit_spec(value, 0, false) {
                engine.set_bandwidth_max(max_bps);
                return (
                    StatusCode::OK,
                    json!({ "status": true, "bandwidth_max": max_bps }),
                );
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
        "script_env_prefixes" => {
            let prefixes: Vec<String> = value
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            engine.update_config(|c| c.script_env_prefixes = prefixes);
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

fn handle_set_server(engine: &NzbEngine, params: &HashMap<String, String>) -> (StatusCode, Value) {
    let Some(name) = params.get("name").filter(|s| !s.trim().is_empty()) else {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing server 'name'" }),
        );
    };
    let host = params
        .get("host")
        .filter(|s| !s.trim().is_empty())
        .cloned()
        .unwrap_or_else(|| "127.0.0.1".into());
    let port: u16 = params
        .get("port")
        .and_then(|s| s.parse().ok())
        .unwrap_or(119);
    let connections: usize = params
        .get("connections")
        .and_then(|s| s.parse().ok())
        .unwrap_or(4);
    let priority: u8 = params
        .get("priority")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let ssl = parse_bool_param(params.get("ssl"), false);
    let ssl_verify = match params.get("ssl_verify").and_then(|s| s.parse::<u8>().ok()) {
        Some(0) => TlsVerifyLevel::Disabled,
        Some(1) => TlsVerifyLevel::Minimal,
        Some(3) => TlsVerifyLevel::Strict,
        _ => TlsVerifyLevel::Medium,
    };
    let ssl_ciphers = params
        .get("ssl_ciphers")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let enabled = parse_bool_param(params.get("enabled"), true);
    let required = parse_bool_param(params.get("required"), false);
    let optional = parse_bool_param(params.get("optional"), false);
    let expire_date = params
        .get("expire_date")
        .cloned()
        .filter(|s| !s.trim().is_empty());
    let retention_days = params
        .get("retention_days")
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);

    let srv = ServerConfig {
        name: name.trim().to_string(),
        display_name: name.trim().to_string(),
        host,
        port,
        username: params.get("username").cloned().unwrap_or_default(),
        password: params.get("password").cloned().unwrap_or_default(),
        connections: connections.max(1),
        priority,
        enabled,
        required,
        optional,
        ssl,
        ssl_verify,
        ssl_ciphers,
        custom_ca_pem: None,
        retention_days,
        quota_bytes: params
            .get("quota_bytes")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0),
        expire_date,
        timeout_secs: 30,
        send_group: parse_bool_param(params.get("send_group"), false),
        ..Default::default()
    };
    engine.upsert_server(srv);
    (StatusCode::OK, json!({ "status": true }))
}

fn handle_del_server(engine: &NzbEngine, params: &HashMap<String, String>) -> (StatusCode, Value) {
    let name = params
        .get("name")
        .or_else(|| params.get("value"))
        .map(|s| s.as_str())
        .unwrap_or("");
    let ok = engine.remove_server(name);
    (StatusCode::OK, json!({ "status": ok }))
}

fn handle_set_category(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let Some(name) = params.get("name").filter(|s| !s.trim().is_empty()) else {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing category 'name'" }),
        );
    };
    let groups: Vec<String> = params
        .get("groups")
        .map(|g| {
            g.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let cat = CategoryConfig {
        name: name.trim().to_string(),
        order: params.get("order").and_then(|s| s.parse().ok()).unwrap_or(10),
        pp: params
            .get("pp")
            .and_then(|s| s.parse::<i32>().ok())
            .and_then(PostProcessLevel::from_i32),
        script: params.get("script").cloned().filter(|s| !s.is_empty()),
        dir: params.get("dir").cloned().unwrap_or_default(),
        priority: params
            .get("priority")
            .and_then(|s| s.parse::<i32>().ok())
            .and_then(Priority::from_i32),
        groups,
    };
    engine.upsert_category(cat);
    (StatusCode::OK, json!({ "status": true }))
}

fn handle_del_category(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let name = params
        .get("name")
        .or_else(|| params.get("value"))
        .map(|s| s.as_str())
        .unwrap_or("");
    let ok = engine.remove_category(name);
    (StatusCode::OK, json!({ "status": ok }))
}

fn parse_bool_param(val: Option<&String>, default: bool) -> bool {
    match val.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("1" | "true" | "yes" | "on") => true,
        Some("0" | "false" | "no" | "off") => false,
        _ => default,
    }
}

/// Parse speedlimit value into `(effective_bps, optional_percent)`:
/// - `"0"` or `"0%"` -> `(0, Some(0))` (unlimited)
/// - `<N>%` or bare `1..=100` (when `allow_bare_percent`) -> percentage of `bandwidth_max_bps`
/// - `<N>K/M/G` or bare `> 100` -> absolute bytes/sec
fn parse_speed_limit_spec(
    raw: &str,
    bandwidth_max_bps: u64,
    allow_bare_percent: bool,
) -> Option<(u64, Option<u8>)> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let up = s.to_ascii_uppercase();
    if let Some(num) = up.strip_suffix('%') {
        let pct_f: f64 = num.trim().parse().ok()?;
        let pct = pct_f.round().clamp(0.0, 100.0) as u8;
        if pct == 0 {
            return Some((0, Some(0)));
        }
        let eff = if bandwidth_max_bps > 0 {
            ((bandwidth_max_bps as u128 * pct as u128) / 100) as u64
        } else {
            0
        };
        return Some((eff, Some(pct)));
    }
    for (suffix, mult) in [
        ("GIB", 1024u64 * 1024 * 1024),
        ("GB", 1024u64 * 1024 * 1024),
        ("G", 1024u64 * 1024 * 1024),
        ("MIB", 1024u64 * 1024),
        ("MB", 1024u64 * 1024),
        ("M", 1024u64 * 1024),
        ("KIB", 1024u64),
        ("KB", 1024u64),
        ("K", 1024u64),
    ] {
        if let Some(num) = up.strip_suffix(suffix) {
            let v: f64 = num.trim().parse().ok()?;
            return Some(((v * mult as f64).round().max(0.0) as u64, None));
        }
    }
    let n = s.parse::<u64>().ok()?;
    if n == 0 {
        return Some((0, Some(0)));
    }
    if allow_bare_percent && n <= 100 {
        let pct = n as u8;
        let eff = if bandwidth_max_bps > 0 {
            ((bandwidth_max_bps as u128 * pct as u128) / 100) as u64
        } else {
            0
        };
        return Some((eff, Some(pct)));
    }
    Some((n, None))
}

fn format_speed(bps: f64) -> String {
    if bps >= 1_048_576.0 {
        format!("{:.2} M", bps / 1_048_576.0)
    } else if bps >= 1024.0 {
        format!("{:.1} K", bps / 1024.0)
    } else {
        format!("{:.0} B", bps)
    }
}

fn format_mb(bytes: u64) -> String {
    let mb = bytes as f64 / 1_048_576.0;
    format!("{mb:.2} MB")
}
