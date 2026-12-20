//! Authenticated JSON-RPC subset. Positional protocol reference:
//! https://nzbget.com/documentation/api/
use crate::{
    auth::{
        authorize_api_action, evaluate_key, extract_header_api_key, resolve_client_access, KeyScope,
    },
    handlers::{route_api_mode, ApiCaller},
    ApiState,
};
use axum::{
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use nzbrush_core::config::{collect_config_secrets, scrub_secrets_in_text};
use nzbrush_engine::engine::NzbEngine;
use serde_json::{json, Value};
use std::{collections::HashMap, net::SocketAddr, sync::Arc};

pub(crate) mod diagnostics;
mod edit;
mod inspect;
mod management;
pub(crate) mod volumes;
const MAX_RPC: usize = 32 * 1024 * 1024;

fn rpc_secrets(cfg: &nzbrush_core::config::Config) -> Vec<String> {
    let mut secrets = collect_config_secrets(cfg);
    secrets.extend([
        cfg.api_key.clone(),
        cfg.nzb_key.clone(),
        cfg.web_password.clone(),
    ]);
    secrets.extend(cfg.servers.iter().map(|s| s.password.clone()));
    secrets
}

fn credential(headers: &HeaderMap) -> Option<String> {
    if let Some(key) = extract_header_api_key(headers) {
        return Some(key.to_owned());
    }
    let (scheme, token) = headers
        .get("authorization")?
        .to_str()
        .ok()?
        .split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let pair = String::from_utf8(STANDARD.decode(token).ok()?).ok()?;
    Some(pair.split_once(':')?.1.to_owned())
}

fn error(id: &Value, code: i32, message: &str) -> Response {
    Json(json!({"version":"1.1","id":id,"error":{"code":code,"message":message}})).into_response()
}

pub(crate) async fn handle(
    State(state): State<ApiState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    req: Request,
) -> Response {
    let (parts, body) = req.into_parts();
    let headers = parts.headers;
    if headers.contains_key("origin")
        || headers.contains_key("sec-fetch-site")
        || headers.contains_key("referer")
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let epoch = state.engine.auth_epoch();
    let cfg = state.engine.config_snapshot();
    let client = resolve_client_access(&cfg, peer.map(|p| p.0), &headers);
    let scope = evaluate_key(&cfg, credential(&headers).as_deref());
    // No cookie sessions, public version exception or add-only credentials.
    if !matches!(scope, KeyScope::ApiKey | KeyScope::Scoped(_)) {
        return (
            StatusCode::UNAUTHORIZED,
            [("www-authenticate", "Basic realm=\"NZBrush\"")],
        )
            .into_response();
    }
    if authorize_api_action(&cfg, "status", None, KeyScope::ApiKey, &client).is_err() {
        return StatusCode::FORBIDDEN.into_response();
    }
    // Keep bounded upload admission for large/streamed requests. Small RPC
    // polls have a separate hard read limit and never contend with uploads.
    const SMALL: usize = 16 * 1024;
    let small = headers
        .get("content-length")
        .and_then(|s| s.to_str().ok()?.parse::<usize>().ok())
        .is_some_and(|n| n <= SMALL);
    let _permit = if small {
        None
    } else {
        let Ok(permit) = state.upload_semaphore.clone().try_acquire_owned() else {
            return StatusCode::TOO_MANY_REQUESTS.into_response();
        };
        Some(permit)
    };
    let bytes = match tokio::time::timeout(
        state.upload_total_timeout,
        axum::body::to_bytes(body, if small { SMALL } else { MAX_RPC }),
    )
    .await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(_)) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
        Err(_) => return StatusCode::REQUEST_TIMEOUT.into_response(),
    };
    let Ok(Ok(mut call)) =
        tokio::task::spawn_blocking(move || serde_json::from_slice::<Value>(&bytes)).await
    else {
        return error(&Value::Null, -32700, "Invalid JSON");
    };
    if !call.is_object() {
        return error(&Value::Null, -32600, "Invalid request");
    }
    let id = call["id"].take();
    if !(id.is_null() || id.is_number() || id.as_str().is_some_and(|s| s.len() <= 256)) {
        return error(&Value::Null, -32600, "Invalid id");
    }
    let bad = || error(&id, -32602, "Invalid or unsupported parameters");
    let failed = || error(&id, -32603, "Operation failed");
    let args = match call.get("params") {
        None => &[][..],
        Some(Value::Array(v)) => v.as_slice(),
        _ => return bad(),
    };
    let hidden = args.first().and_then(Value::as_bool).unwrap_or(false);
    let method = call["method"]
        .as_str()
        .filter(|s| s.len() <= 64)
        .unwrap_or("")
        .to_owned();
    let method = method.as_str();
    if let Some(mode) = management::mode(method) {
        if state.engine.auth_epoch() != epoch
            || authorize_api_action(&cfg, mode, None, scope, &client).is_err()
        {
            return StatusCode::FORBIDDEN.into_response();
        }
        let Some(result) = management::run(&state, &cfg, method, args, epoch).await else {
            return bad();
        };
        return Json(json!({"version":"1.1","id":id,"result":result})).into_response();
    }
    let inspection =
        matches!(method, "listfiles" | "postqueue" | "log" | "loadlog").then(|| args.to_vec());
    let mut params = HashMap::new();
    let mut uploaded = None;
    let mut drone = None;
    let mut edit = None;
    let number = args
        .first()
        .and_then(Value::as_u64)
        .filter(|n| *n <= i32::MAX as u64);
    let mut saved_rate = None;
    let mut log_entry = None;
    let mode = match method {
        "pausepost" if args.is_empty() => "pause_pp",
        "resumepost" if args.is_empty() => "resume_pp",
        "pausescan" | "resumescan" if args.is_empty() => "watched_now",
        "scan" if matches!(args, [] | [Value::Bool(_)]) => "watched_now",
        "shutdown" if args.is_empty() => "shutdown",
        "reload" if args.is_empty() => "restart",
        "saveconfig" => {
            // The only persisted compatibility option. Reject arbitrary paths,
            // credential fields and partial application of multi-option writes.
            let [Value::Array(rows)] = args else {
                return bad();
            };
            let [Value::Object(row)] = rows.as_slice() else {
                return bad();
            };
            if row.len() != 2 || !row.get("Name").is_some_and(|n| n == "DownloadRate") {
                return bad();
            }
            let Some(limit) = row
                .get("Value")
                .and_then(Value::as_str)
                .and_then(|v| v.parse::<u32>().ok())
                .filter(|n| *n <= i32::MAX as u32)
            else {
                return bad();
            };
            saved_rate = Some(u64::from(limit) * 1024);
            "set_config"
        }
        "loadconfig" if args.is_empty() => "get_config",
        "rate" if args.len() == 1 && number.is_some() => "config",
        "scheduleresume" if args.len() == 1 && number.is_some_and(|n| n <= 365 * 86400) => {
            params.insert("name".into(), "set_pause".into());
            "config"
        }
        "fetchfeed" if args.len() == 1 && number.is_some() => "rss_now",
        "writelog" => {
            let [Value::String(kind), Value::String(message)] = args else {
                return bad();
            };
            let level = match kind.as_str() {
                "WARNING" | "ERROR" => 0,
                "INFO" => 1,
                "DEBUG" => 2,
                "DETAIL" => 3,
                _ => return bad(),
            };
            if message.len() > 4096 || message.chars().any(char::is_control) {
                return bad();
            }
            let clean = scrub_secrets_in_text(message, &rpc_secrets(&cfg));
            log_entry = Some((level, format!("[{kind}] {clean}")));
            "config"
        }
        "listfiles" | "postqueue" if inspect::valid(method, args) => "queue",
        "log" | "loadlog" if inspect::valid(method, args) => "get_logs",
        "version" | "status" if args.is_empty() => "status",
        "config" if args.is_empty() => "get_config",
        "pausedownload" | "resumedownload" if args.is_empty() => {
            if method == "pausedownload" {
                "pause"
            } else {
                "resume"
            }
        }
        "listgroups" if args.is_empty() || matches!(args,[n] if n.as_u64()==Some(0)) => "queue",
        "history" if args.is_empty() || matches!(args,[n] if n.is_boolean()) => "history",
        "append" => {
            let Ok(Some(append)) =
                tokio::task::spawn_blocking(move || parse_append(&call["params"])).await
            else {
                return bad();
            };
            params = append.params;
            uploaded = append.file;
            drone = append.drone;
            if uploaded.is_some() {
                "addfile"
            } else {
                "addurl"
            }
        }
        "editqueue" => {
            let Some(request) = edit::parse(args) else {
                return bad();
            };
            edit = Some(request);
            params.insert("name".into(), "edit".into());
            "queue"
        }
        _ => return error(&id, -32601, "Unsupported method or arguments"),
    };
    // Restrict scoped RPC to the same actions and fields as the SAB API.
    // Never authorize the generic queue edit handler as a read operation.
    let mut action = params.get("name").map(String::as_str);
    let mut check_mode = mode;
    if matches!(scope, KeyScope::Scoped(_)) {
        match method {
            "listgroups" | "history" | "append" => {}
            "editqueue" => {
                action = Some(match edit.as_ref().map(|e| e.cmd.as_str()) {
                    Some("grouppause") => "pause",
                    Some("groupresume") => "resume",
                    Some("groupsetpriority") => "priority",
                    Some("groupsetcategory") => "change_cat",
                    Some("groupmoveoffset" | "groupmovetop" | "groupmovebottom") => "move",
                    _ => return StatusCode::FORBIDDEN.into_response(),
                })
            }
            "pausedownload" | "resumedownload" => {
                check_mode = "queue";
                action = Some(mode)
            }
            "status" | "version" => check_mode = "queue",
            _ => return StatusCode::FORBIDDEN.into_response(),
        }
    }
    if state.engine.auth_epoch() != epoch
        || authorize_api_action(&cfg, check_mode, action, scope, &client).is_err()
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let engine = state.engine.clone();
    let mut result = match method {
        // Download clients negotiate the NZBGet dialect with a numeric version.
        // Keep the application version separate from this compatibility level.
        "version" => json!("21.1"),
        "pausescan" | "resumescan" => {
            engine.set_scan_paused(method == "pausescan");
            json!(true)
        }
        "scan" if !hidden => {
            if engine.is_scan_paused() {
                json!(false)
            } else {
                tokio::spawn(async move {
                    let _ = engine.scan_watch_dir(false).await;
                });
                json!(true)
            }
        }
        "scan" if engine.is_scan_paused() => json!(false),
        "rate" => {
            let limit = number.unwrap_or_default();
            engine.set_speed_limit_spec(limit * 1024, (limit == 0).then_some(0));
            json!(true)
        }
        "scheduleresume" => {
            engine.schedule_resume(number.unwrap_or_default() as u32);
            json!(true)
        }
        "fetchfeed" => {
            let feed = number.unwrap_or_default() as usize;
            let report = if feed == 0 {
                engine.poll_rss(false).await
            } else if let Some(f) = cfg.rss_feeds.get(feed - 1) {
                engine.poll_single_rss_feed(&f.name, false).await
            } else {
                return bad();
            };
            json!(report.is_ok_and(|r| r.feeds_failed.is_empty()))
        }
        "writelog" => {
            let Some((level, message)) = log_entry else {
                return bad();
            };
            engine.record_log(level, "rpc", &message);
            json!(true)
        }
        "saveconfig" => {
            let Some(rate) = saved_rate else { return bad() };
            let saved = tokio::task::spawn_blocking(move || {
                engine.try_update_config_with(|c| {
                    use nzbrush_core::error::NzbError;
                    if c.config_lock || engine.auth_epoch() != epoch {
                        return Err(NzbError::Config("Access denied".into()));
                    }
                    c.bandwidth_max_bps = rate;
                    c.bandwidth_limit_bps = rate;
                    c.speedlimit_percent = None;
                    Ok(())
                })
            })
            .await;
            json!(matches!(saved, Ok(Ok(()))))
        }
        "loadconfig" => {
            let Some(path) = engine.config_path() else {
                return failed();
            };
            let Ok(Ok(disk)) =
                tokio::task::spawn_blocking(move || nzbrush_core::config::Config::load_toml(&path))
                    .await
            else {
                return failed();
            };
            client_config(&disk)
        }
        "editqueue" => {
            let Some(request) = edit else { return bad() };
            let Ok(ok) = tokio::task::spawn_blocking(move || {
                edit::apply(&engine, request, matches!(scope, KeyScope::ApiKey))
            })
            .await
            else {
                return failed();
            };
            json!(ok.unwrap_or(false))
        }
        "listfiles" | "postqueue" | "log" | "loadlog" => {
            let op = method.to_owned();
            let params = inspection.unwrap_or_default();
            let Ok(Some(v)) =
                tokio::task::spawn_blocking(move || inspect::read(&engine, &op, &params)).await
            else {
                return failed();
            };
            v
        }
        "config" => client_config(&cfg),
        "listgroups" | "history" | "status" => {
            let operation = method.to_owned();
            let Ok(Some(value)) =
                tokio::task::spawn_blocking(move || read_rpc(&engine, &operation, hidden)).await
            else {
                return failed();
            };
            value
        }
        _ => {
            let caller = ApiCaller {
                scope,
                auth_via: "api_key",
                session_user: None,
                session_csrf: None,
                client,
                headers,
            };
            let (code, result) =
                route_api_mode(state, cfg, mode.to_string(), params, uploaded, caller).await;
            let ok = code.is_success() && result["status"] == true;
            if method == "append" {
                if ok {
                    let Some(key) = result["nzo_ids"][0].as_str().map(str::to_owned) else {
                        return failed();
                    };
                    let Ok(Ok(id)) = tokio::task::spawn_blocking(move || {
                        engine.rpc_append_id(&key, drone.as_deref())
                    })
                    .await
                    else {
                        return failed();
                    };
                    json!(id)
                } else {
                    json!(0)
                }
            } else {
                json!(ok)
            }
        }
    };
    if matches!(scope, KeyScope::Scoped(_)) {
        if let Some(status) = result.as_object_mut() {
            status.remove("NewsServers");
        }
        if let Some(rows) = result.as_array_mut() {
            for row in rows.iter_mut().filter_map(Value::as_object_mut) {
                row.retain(|k, _| {
                    matches!(
                        k.as_str(),
                        "Name"
                            | "NZBName"
                            | "NZBNicename"
                            | "NZBID"
                            | "ID"
                            | "Category"
                            | "Priority"
                            | "Status"
                            | "HistoryTime"
                            | "FileSizeMB"
                            | "RemainingSizeMB"
                    )
                });
            }
        }
    }
    Json(json!({"version":"1.1","id":id,"result":result})).into_response()
}

// A small allowlist, never serialize the daemon configuration for this RPC.
fn client_config(cfg: &nzbrush_core::config::Config) -> Value {
    use nzbrush_core::category::resolve_category_dir;
    use nzbrush_core::config::PostProcessLevel;
    let mut rows = Vec::new();
    let secrets = rpc_secrets(cfg);
    let mut push = |name: &str, value: &str| {
        rows.push(json!({"Name":name,"Value":scrub_secrets_in_text(value,&secrets)}))
    };
    let unpack = |pp| {
        if matches!(pp, PostProcessLevel::Unpack | PostProcessLevel::Delete) {
            "yes"
        } else {
            "no"
        }
    };
    for (i, s) in cfg.servers.iter().enumerate() {
        push(
            &format!("Server{}.Active", i + 1),
            if s.enabled { "yes" } else { "no" },
        );
    }
    for (i, f) in cfg.rss_feeds.iter().enumerate() {
        push(&format!("Feed{}.Name", i + 1), &f.name);
    }
    let default = cfg.categories.iter().find(|c| c.name == "*");
    let dir = resolve_category_dir(&cfg.complete_dir, default.map_or("", |c| &c.dir)).0;
    push("DownloadRate", &(cfg.bandwidth_max_bps / 1024).to_string());
    push("DestDir", &dir.to_string_lossy());
    push("AppendCategoryDir", "no");
    push(
        "Unpack",
        unpack(default.and_then(|c| c.pp).unwrap_or(cfg.default_pp)),
    );
    if let Some(days) = cfg
        .history_retention
        .strip_prefix("days:")
        .and_then(|n| n.parse::<std::num::NonZeroU32>().ok())
    {
        push("KeepHistory", &days.to_string());
    }
    for (i, cat) in cfg
        .categories
        .iter()
        .filter(|c| c.name != "*" && !c.name.is_empty())
        .enumerate()
    {
        let prefix = format!("Category{}", i + 1);
        let path = resolve_category_dir(&cfg.complete_dir, &cat.dir).0;
        push(&format!("{prefix}.Name"), &cat.name);
        push(&format!("{prefix}.DestDir"), &path.to_string_lossy());
        push(
            &format!("{prefix}.Unpack"),
            unpack(cat.pp.unwrap_or(cfg.default_pp)),
        );
    }
    Value::Array(rows)
}

struct Append {
    drone: Option<String>,
    params: HashMap<String, String>,
    file: Option<(String, Vec<u8>)>,
}
// Some *Arr clients attach an opaque "drone" correlation marker. Recognize
// only this metadata; never turn arbitrary PPParameters into script settings.
fn parse_drone(value: &Value) -> Option<Option<String>> {
    let (name, tag) = match value.as_array()?.as_slice() {
        [] => return Some(None),
        [name, tag] => (name, tag),
        [Value::Object(field)] if field.len() == 2 => (field.get("Name")?, field.get("Value")?),
        _ => return None,
    };
    let tag = tag.as_str()?;
    (name.as_str()?.eq_ignore_ascii_case("drone")
        && !tag.is_empty()
        && tag.len() <= 128
        && tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b)))
    .then(|| Some(tag.to_owned()))
}

fn parse_append(params: &Value) -> Option<Append> {
    let args = params.as_array()?;
    if !(2..=11).contains(&args.len()) {
        return None;
    }
    let name = args[0].as_str()?;
    let content = args[1].as_str()?;
    if name.len() > 1024
        || name.contains(['/', '\\', '\0'])
        || content.is_empty()
        || args
            .get(2)
            .is_some_and(|v| v.as_str().is_some_and(|s| s.len() > 1024))
    {
        return None;
    }
    let mut params = HashMap::new();
    if let Some(cat) = args.get(2) {
        params.insert("cat".into(), cat.as_str()?.to_owned());
    }
    let priority = match args.get(3) {
        None => 0,
        Some(n) => n.as_i64()?,
    };
    let paused = match args.get(5) {
        None => false,
        Some(p) => p.as_bool()?,
    };
    let mapped = if paused {
        -2
    } else if priority >= 900 {
        2
    } else {
        priority.signum()
    };
    params.insert("priority".into(), mapped.to_string());
    let key = match args.get(6) {
        None => "",
        Some(v) => {
            let raw = v.as_str()?;
            if raw.len() > 256 || raw.chars().any(char::is_control) {
                return None;
            }
            raw.trim()
        }
    };
    let score = match args.get(7) {
        None => 0,
        Some(v) => i32::try_from(v.as_i64()?).ok()?,
    };
    if !key.is_empty() {
        params.insert("dupekey".into(), key.into());
        params.insert("dupescore".into(), score.to_string());
    } else if score != 0 {
        return None;
    }
    if args.get(4).is_some_and(|v| v != false) {
        return None;
    }
    if let Some(value) = args.get(8) {
        let mode = value.as_str()?.trim();
        if !mode.is_empty() {
            let mode = nzbrush_core::config::DupeMode::parse(mode)?;
            // Arr clients routinely send ALL without a group. Keep local
            // duplicate policy for that legacy form, including Off and Pause.
            if !key.is_empty() || mode != nzbrush_core::config::DupeMode::All {
                params.insert("dupemode".into(), mode.as_str().into());
            }
        }
    }
    // Newer NZBGet adds AutoCategory before the PPParameters array.
    let drone = match args.get(9..) {
        None | Some([]) | Some([Value::Bool(false)]) => None,
        Some([pp] | [Value::Bool(false), pp]) => parse_drone(pp)?,
        _ => return None,
    };
    let file = if content.starts_with("http://") || content.starts_with("https://") {
        if content.len() > crate::MAX_FORM_TEXT_BYTES {
            return None;
        }
        params.insert("name".into(), content.to_owned());
        if !name.is_empty() {
            params.insert("nzbname".into(), name.to_owned());
        }
        None
    } else {
        if !name.to_ascii_lowercase().ends_with(".nzb") {
            return None;
        }
        Some((name.to_owned(), STANDARD.decode(content).ok()?))
    };
    Some(Append {
        params,
        file,
        drone,
    })
}

fn sizes(row: &mut Value, key: &str, bytes: u64) {
    row[format!("{key}Lo")] = json!(bytes as u32);
    row[format!("{key}Hi")] = json!(bytes >> 32);
    row[format!("{key}MB")] = json!(bytes >> 20);
}

fn read_rpc(engine: &Arc<NzbEngine>, method: &str, hidden: bool) -> Option<Value> {
    let cfg = engine.config_snapshot();
    let secrets = rpc_secrets(&cfg);
    let clean = |s: &str| {
        nzbrush_core::logging::redact_braced_passwords(&scrub_secrets_in_text(s, &secrets))
    };
    let mut keys = vec![];
    let mut rows = vec![];
    if method == "history" {
        let entries = if hidden {
            engine.list_all_history()
        } else {
            engine.list_history(false, false, None, None)
        }
        .ok()?;
        for item in entries {
            keys.push(item.nzo_id);
            let ok = item.status == "Completed";
            let deleted = item.status == "Deleted";
            let ran = |stage: &str| item.stage_log.iter().any(|s| s.name == stage);
            let par = ran("Repair") || ran("Verify");
            let unpack = ran("Unpack");
            let stage = |present: bool| if ok && present { "SUCCESS" } else { "NONE" };
            let status = match item.status.as_str() {
                "Completed" if !par && !unpack && !ran("Script") => "SUCCESS/HEALTH",
                "Completed" => "SUCCESS/ALL",
                "Deleted" if item.fail_message == "DUPE" => "DELETED/DUPE",
                "Deleted" => "DELETED/MANUAL",
                _ if unpack => "FAILURE/UNPACK",
                _ if par => "FAILURE/PAR",
                _ => "FAILURE/HEALTH",
            };
            // Arr also evaluates individual fields, independently of Status.
            // Never report a failed transfer as a successful, skipped check.
            // Also protect legacy rows predating shared_output.
            let category = cfg
                .categories
                .iter()
                .find(|c| c.name.eq_ignore_ascii_case(&item.category))
                .or_else(|| cfg.categories.iter().find(|c| c.name == "*"));
            let (root, flat) = nzbrush_core::category::resolve_category_dir(
                &cfg.complete_dir,
                category.map_or("", |c| &c.dir),
            );
            let dir = if flat
                || std::path::Path::new(&item.path) == root
                || std::path::Path::new(&item.path) == cfg.complete_dir
            {
                String::new()
            } else {
                clean(&item.path)
            };
            let mut row = json!({
                "Kind":"NZB","Name":clean(&item.name),"NZBName":clean(&item.name),
                "Category":clean(&item.category),"HistoryTime":item.completed,
                "Status":status,"DestDir":dir,"FinalDir":dir,
                "ParStatus":if matches!(status,"FAILURE/PAR"|"FAILURE/HEALTH") {"FAILURE"}else{stage(par)},
                "UnpackStatus":if status=="FAILURE/UNPACK" {"FAILURE"}else{stage(unpack)},
                "MoveStatus":if ok {"SUCCESS"}else{"NONE"},
                "ScriptStatus":stage(ran("Script")),"ScriptStatuses":[],
                "DeleteStatus":if deleted && item.fail_message=="DUPE" {"DUPE"}else if deleted {"MANUAL"}else{"NONE"},"MarkStatus":"NONE",
                "UrlStatus":"NONE",
            });
            sizes(&mut row, "FileSize", item.bytes);
            rows.push(row);
        }
    } else {
        let jobs = engine.list_active_jobs().ok()?;
        let standby = engine.standby_candidates().ok()?;
        if method == "status" {
            let d = engine.diagnostics();
            let mut row = json!({"DownloadPaused":d.global_paused,"PostPaused":d.pp_paused,"ScanPaused":engine.is_scan_paused(),"ResumeTime":engine.scheduled_resume_time().or(d.pause_until_ts).unwrap_or_default(),"DownloadRate":d.current_bytes_per_sec as u64,"DownloadLimit":d.bandwidth_limit_bps,"PostJobCount":jobs.iter().filter(|j|j.status.is_postproc()).count()});
            sizes(
                &mut row,
                "RemainingSize",
                jobs.iter()
                    .filter(|j| !standby.contains(&j.nzo_id) && !j.status.is_postproc())
                    .fold(0u64, |n, j| {
                        n.saturating_add(j.bytes_total.saturating_sub(j.bytes_downloaded))
                    }),
            );
            row["NewsServers"] = Value::Array(
                cfg.servers
                    .iter()
                    .enumerate()
                    .map(|(i, s)| json!({"ID":i+1,"Active":s.enabled}))
                    .collect(),
            );
            sizes(&mut row, "DownloadedSize", d.total_bytes_downloaded);
            return Some(row);
        }
        for job in jobs {
            let paused = standby.contains(&job.nzo_id)
                || job.status == nzbrush_core::state::JobStatus::Paused;
            keys.push(job.nzo_id);
            let status = match job.status.as_str() {
                _ if paused => "PAUSED",
                "Fetching" => "FETCHING",
                "Verifying" => "VERIFYING_SOURCES",
                "RunningScript" => "EXECUTING_SCRIPT",
                other => other,
            };
            let mut row = json!({"Kind":"NZB","NZBName":clean(&job.name),"NZBNicename":clean(&job.name),"Category":clean(&job.category),"Status":status.to_ascii_uppercase(),"Priority":match job.priority.as_i32(){2=>900,1=>50,-1=>-50,_=>0}});
            // Report the active download for this group, not pool-wide sockets.
            row["ActiveDownloads"] = json!(u8::from(status == "Downloading"));
            sizes(&mut row, "FileSize", job.bytes_total);
            let remaining = job.bytes_total.saturating_sub(job.bytes_downloaded);
            sizes(&mut row, "RemainingSize", remaining);
            // Arr clients compare the paused byte count to the remaining bytes.
            sizes(&mut row, "PausedSize", if paused { remaining } else { 0 });
            rows.push(row);
        }
    }
    for (row, reference) in rows.iter_mut().zip(engine.rpc_job_refs(&keys).ok()?) {
        // Both group and history readers enumerate Parameters. Do not project
        // job passwords, URLs or arbitrary submission metadata into this array.
        if reference.shared_output && method == "history" {
            row["DestDir"] = json!("");
            row["FinalDir"] = json!("");
        }
        row["DupeMode"] = json!(reference.mode);
        row["DupeScore"] = json!(reference.score);
        if method == "history" {
            row["MarkStatus"] = json!(reference.mark);
            row["DupeBackup"] = json!(reference.backup || row["DeleteStatus"] == "DUPE");
        }
        let id = reference.id;
        row["Parameters"] = reference.drone.map_or_else(
            || json!([]),
            |tag| json!([{"Name":"drone","Value":clean(&tag)}]),
        );
        for (name, value) in reference.parameters {
            row["Parameters"]
                .as_array_mut()?
                .push(json!({"Name":clean(&name),"Value":clean(&value)}));
        }
        row["NZBID"] = json!(id);
        row["ID"] = json!(id);
    }
    Some(Value::Array(rows))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::tests::{sample_nzb, TestApiHarness};

    #[test]
    fn config_is_a_sanitized_list_with_real_category_paths() {
        use nzbrush_core::config::{CategoryConfig, Config, PostProcessLevel};
        let mut cfg = Config::with_base_dir(std::path::Path::new("/lab"));
        cfg.api_key = "private-sentinel".to_owned();
        cfg.categories = vec![
            CategoryConfig::default(),
            CategoryConfig {
                name: "tv".into(),
                dir: "shows*".into(),
                pp: Some(PostProcessLevel::Download),
                ..Default::default()
            },
        ];
        let rows = client_config(&cfg);
        let field = |name: &str| {
            rows.as_array()
                .unwrap()
                .iter()
                .find(|v| v["Name"] == name)
                .unwrap()["Value"]
                .as_str()
                .unwrap()
        };
        assert_eq!(field("Category1.Name"), "tv");
        assert_eq!(field("Category1.Unpack"), "no");
        assert_eq!(
            std::path::Path::new(field("Category1.DestDir")),
            cfg.complete_dir.join("shows")
        );
        assert!(!rows.to_string().contains("private-sentinel"));
    }

    #[test]
    fn append_accepts_arr_metadata_but_never_executes_pp_options() {
        let mut args = json!([
            "",
            "https://example.invalid/get",
            "test",
            0,
            false,
            true,
            "",
            0,
            "all",
            ["drone", "15826e57e5684df69e91dcb82504374c"]
        ]);
        let opts = parse_append(&args).unwrap();
        assert!(opts.file.is_none());
        assert_eq!(opts.params["name"], "https://example.invalid/get");
        assert_eq!(opts.params["cat"], "test");
        assert_eq!(opts.params["priority"], "-2");
        assert!(!opts.params.contains_key("dupemode"));
        let mut grouped = args.clone();
        grouped[6] = json!("episode");
        assert_eq!(parse_append(&grouped).unwrap().params["dupemode"], "ALL");
        grouped[6] = json!("");
        grouped[8] = json!("FORCE");
        assert_eq!(parse_append(&grouped).unwrap().params["dupemode"], "FORCE");
        for pp in [json!([]), json!([{"Name":"drone","Value":"abc"}])] {
            args[9] = pp;
            assert!(parse_append(&args).is_some());
        }
        for invalid in [
            json!(true),
            json!(["*Unpack:", "yes"]),
            json!(["drone", "a\nb"]),
            json!(["drone", "ok", "other", "no"]),
            json!([{"Name":"script","Value":"bad"}]),
        ] {
            args[9] = invalid;
            assert!(parse_append(&args).is_none());
        }
        args[9] = json!(false);
        args.as_array_mut().unwrap().push(json!(["drone", "abc"]));
        assert!(parse_append(&args).is_some());
        args[6] = json!("ranked");
        assert!(parse_append(&args).is_some());
        args[8] = json!("score");
        assert!(parse_append(&args).is_some());
        args[9] = json!(true);
        assert!(parse_append(&args).is_none());
    }

    #[test]
    fn append_score_routes_to_the_same_candidate_group() {
        let mut args = json!(["file.nzb", "YQ==", "", 0, false, false, "episode", -5, "SCORE"]);
        let opts = parse_append(&args).unwrap().params;
        assert_eq!(opts["dupekey"], "episode");
        assert_eq!(opts["dupescore"], "-5");
        for invalid in ["x".repeat(257), "a\nb".into()] {
            args[6] = json!(invalid);
            assert!(parse_append(&args).is_none());
        }
        args[6] = json!("episode");
        args[8] = json!("FORCE");
        assert_eq!(parse_append(&args).unwrap().params["dupemode"], "FORCE");
        args[8] = json!("invalid");
        assert!(parse_append(&args).is_none());
    }

    #[tokio::test]
    async fn authenticated_rpc_queue_roundtrip() {
        let api = TestApiHarness::with_custom_state(|_| {}).await;
        let client = reqwest::Client::new();
        let url = format!("http://{}/jsonrpc", api.addr);
        let post = |method: &str, params: Value| {
            client
                .post(&url)
                .basic_auth("nzbget", Some("test-api-key"))
                .json(&json!({"id":1,"method":method,"params":params}))
        };
        for key in ["", "test-nzb-key"] {
            assert_eq!(
                client
                    .post(&url)
                    .header("X-Api-Key", key)
                    .send()
                    .await
                    .unwrap()
                    .status(),
                401
            );
        }
        assert_eq!(
            post("version", json!([]))
                .header("origin", "https://example.invalid")
                .send()
                .await
                .unwrap()
                .status(),
            403
        );
        let version = client
            .post(&url)
            .header("X-Api-Key", "test-api-key")
            .json(&json!({"method":"version"}))
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap();
        assert_eq!(version["result"], "21.1");
        let rpc = |method: &str, params: Value| {
            let req = post(method, params);
            async move {
                let body = req.send().await.unwrap().json::<Value>().await.unwrap();
                assert_eq!(body["id"], 1);
                assert!(!body.to_string().contains("test-api-key"));
                body
            }
        };
        for (cmd, field, paused) in [
            ("pausedownload", "DownloadPaused", true),
            ("resumedownload", "DownloadPaused", false),
            ("pausepost", "PostPaused", true),
            ("pausescan", "ScanPaused", true),
            ("resumepost", "PostPaused", false),
            ("resumescan", "ScanPaused", false),
        ] {
            assert_eq!(rpc("scheduleresume", json!([60])).await["result"], true);
            assert_eq!(rpc(cmd, json!([])).await["result"], true);
            let status = rpc("status", json!([])).await;
            assert_eq!(status["result"][field], paused);
            assert_eq!(status["result"]["ResumeTime"], 0, "{cmd}");
        }
        let options = json!([[{"Name":"DownloadRate","Value":"123"}]]);
        assert_eq!(rpc("saveconfig", options.clone()).await["result"], true);
        assert!(rpc("loadconfig", json!([])).await["result"]
            .as_array()
            .unwrap()
            .contains(&options[0][0]));
        assert!(rpc(
            "saveconfig",
            json!([[{"Name":"ControlPassword","Value":"x"}]])
        )
        .await
        .get("error")
        .is_some());
        let info = rpc("sysinfo", json!([])).await;
        assert_eq!(info["result"]["CPU"]["Arch"], std::env::consts::ARCH);
        assert_eq!(info["result"]["Network"]["PublicIP"], "");
        let report = rpc("systemhealth", json!([])).await;
        assert!(report["result"]["Sections"].is_array());
        assert!(!report
            .to_string()
            .contains(&api.path().to_string_lossy().to_string()));
        assert_eq!(rpc("logupdate", json!([0, 5])).await["result"], json!([]));
        assert_eq!(rpc("logscript", json!([0, 5])).await["result"], json!([]));
        assert!(rpc("logscript", json!([1, 1])).await.get("error").is_some());
        api.engine
            .insert_script_log(&nzbrush_core::state::ScriptLogRecord {
                id: 0,
                nzo_id: "job".into(),
                script_name: "/private/script".into(),
                stage: "post".into(),
                exit_code: 2,
                output: "test-api-key".into(),
                started_at: 1,
                finished_at: 2,
            })
            .unwrap();
        let log = rpc("logscript", json!([0, 1])).await;
        assert_eq!(log["result"][0]["Time"], 2);
        assert!(!log.to_string().contains("/private/script"));
        assert!(rpc("loadextensions", json!([false])).await["result"].is_array());
        let volumes = rpc("servervolumes", json!([])).await;
        assert_eq!(volumes["result"][1]["ServerID"], 1);
        for row in volumes["result"].as_array().unwrap() {
            for (slot, key, len) in [
                ("SecSlot", "BytesPerSeconds", 60),
                ("MinSlot", "BytesPerMinutes", 60),
                ("HourSlot", "BytesPerHours", 24),
            ] {
                assert_eq!(row[key].as_array().unwrap().len(), len);
                assert!(row[slot].as_u64().unwrap() < len as u64);
                assert!(row[key][0]["SizeLo"].is_number());
            }
            assert_eq!(
                row["ArticlesPerDays"].as_array().unwrap().len(),
                row["DaySlot"].as_u64().unwrap() as usize + 1
            );
        }
        assert_eq!(
            rpc("resetservervolume", json!([1, "CUSTOM"])).await["result"],
            true
        );
        assert_eq!(
            rpc("servervolumes", json!([])).await["result"][1]["CustomSizeLo"],
            0
        );
        assert!(
            rpc("configtemplates", json!([true])).await["result"][0]["Template"]
                .as_str()
                .unwrap()
                .contains("DownloadRate")
        );
        for active in [false, true] {
            assert_eq!(
                rpc("editserver", json!([[{"ID":1,"Active":active}]])).await["result"],
                true
            );
            assert_eq!(api.engine.config_snapshot().servers[0].enabled, active);
            assert_eq!(
                rpc("status", json!([])).await["result"]["NewsServers"][0]["Active"],
                active
            );
        }
        assert!(rpc(
            "editserver",
            json!([[{"ID":1,"Active":false},{"ID":9,"Active":false}]])
        )
        .await
        .get("error")
        .is_some());
        assert!(api.engine.config_snapshot().servers[0].enabled);
        assert!(rpc(
            "testserver",
            json!(["bad host", 119, "", "", false, "", 10, 2])
        )
        .await
        .get("error")
        .is_some());
        for limit in [100, 0] {
            assert_eq!(rpc("rate", json!([limit])).await["result"], true);
            assert_eq!(
                rpc("status", json!([])).await["result"]["DownloadLimit"],
                limit * 1024
            );
        }
        assert_eq!(rpc("scheduleresume", json!([60])).await["result"], true);
        assert!(api.engine.scheduled_resume_time().is_some());
        assert!(!api.engine.is_global_paused());
        assert_eq!(rpc("scheduleresume", json!([0])).await["result"], true);
        assert_eq!(api.engine.scheduled_resume_time(), None);
        assert_eq!(
            rpc("writelog", json!(["INFO", "test-api-key"])).await["result"],
            true
        );
        assert_eq!(rpc("loadlog", json!([1, 0, 10])).await["result"], json!([]));
        api.engine.update_config(|c| c.config_lock = true);
        for (cmd, args) in [
            ("rate", json!([50])),
            ("testserver", json!([])),
            ("editserver", json!([])),
            ("resetservervolume", json!([])),
            ("previewfeed", json!([])),
            ("reload", json!([])),
            ("shutdown", json!([])),
            ("scheduleresume", json!([60])),
        ] {
            assert_eq!(post(cmd, args).send().await.unwrap().status(), 403);
        }
        api.engine.update_config(|c| c.config_lock = false);
        assert_eq!(rpc("postqueue", json!([0])).await["result"], json!([]));
        assert!(rpc("log", json!([0, 10])).await["result"].is_array());
        assert!(rpc("log", json!([1, 1])).await.get("error").is_some());
        let config = rpc("config", json!([])).await;
        assert!(config["result"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["Name"] == "DestDir"));
        assert!(rpc("config", json!(["Server1.Password"]))
            .await
            .get("error")
            .is_some());
        let add = rpc(
            "append",
            json!([
                "sample.nzb",
                STANDARD.encode(sample_nzb()),
                "",
                0,
                false,
                true,
                "",
                0,
                "SCORE",
                false,
                ["drone", "test123"]
            ]),
        )
        .await;
        assert!(add["result"].as_u64().is_some_and(|id| id > 0), "{add}");
        let id = &add["result"];
        assert_eq!(
            rpc("listgroups", json!([0])).await["result"][0]["NZBID"],
            *id
        );
        assert!(rpc("editqueue", json!(["GroupResume", "", []])).await["error"].is_object());
        for (cmd, status) in [("GroupResume", "QUEUED"), ("GroupPause", "PAUSED")] {
            assert_eq!(
                rpc("editqueue", json!([cmd, "", [id]])).await["result"],
                true
            );
            let files = rpc("listfiles", json!([0, 0, 0])).await;
            assert!(files["result"][0]["ID"].as_i64().unwrap() > 0);
            let groups = rpc("listgroups", json!([])).await;
            let group = &groups["result"][0];
            assert_eq!(
                group["Parameters"],
                json!([{"Name":"drone","Value":"test123"}])
            );
            assert_eq!(
                group["PausedSizeLo"],
                if status == "PAUSED" { 61440 } else { 0 }
            );
            assert_eq!(group["PausedSizeHi"], 0);
            assert_eq!(group["PausedSizeMB"], 0);
            assert_eq!(groups["result"][0]["Status"], status);
            assert_eq!(groups["result"][0]["NZBID"], *id);
        }
        assert_eq!(rpc("history", json!([false])).await["result"], json!([]));
        let original = api.engine.list_active_jobs().unwrap().pop().unwrap();
        assert!(original.work_dir.is_dir());
        let f = rpc("listfiles", json!([0, 0, id])).await["result"][0]["ID"].clone();
        let fs = rpc("listfiles", json!([0, 0, id])).await["result"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["ID"].clone())
            .collect::<Vec<_>>();
        assert_eq!(
            rpc("editqueue", json!(["GroupResume", "", [id]])).await["result"],
            true
        );
        assert_eq!(
            rpc("editqueue", json!(["FilePause", "", fs])).await["result"],
            true
        );
        api.engine.pause_job(&original.nzo_id).unwrap();
        api.engine.resume_job_async(&original.nzo_id).await.unwrap();
        assert!(api
            .engine
            .state_store()
            .rpc_paused_files(&original.nzo_id)
            .unwrap()
            .is_empty());
        assert_eq!(
            rpc("editqueue", json!(["FilePause", "", fs])).await["result"],
            true
        );
        api.engine.pause_job(&original.nzo_id).unwrap();
        api.engine
            .state_store()
            .rpc_set_file_stop(&original.nzo_id, true)
            .unwrap();
        assert_eq!(
            rpc("editqueue", json!(["FileResume", "", [f]])).await["result"],
            true
        );
        assert_eq!(
            rpc("listgroups", json!([])).await["result"][0]["Status"],
            "QUEUED"
        );
        assert_eq!(
            api.engine
                .state_store()
                .rpc_paused_files(&original.nzo_id)
                .unwrap()
                .len(),
            2
        );
        for (cmd, param, target) in [
            ("GroupResume", "", id),
            ("FilePause", "", &f),
            ("FileResume", "", &f),
            ("GroupSetName", "changed", id),
            ("GroupSetCategory", "tv", id),
            ("GroupSetPriority", "50", id),
            ("GroupSetParameter", "*Unpack:=yes", id),
            ("GroupSetParameter", "Sort:Category=movies", id),
            ("GroupSetDupeKey", "batch-1", id),
            ("GroupSetDupeScore", "133", id),
            ("GroupSetDupeMode", "ALL", id),
            ("GroupPause", "", id),
            ("GroupDelete", "", id),
        ] {
            assert_eq!(
                rpc("editqueue", json!([cmd, param, [target]])).await["result"],
                true,
                "{cmd}"
            );
            if cmd.starts_with("File") {
                assert_eq!(
                    rpc("listfiles", json!([0, 0, id])).await["result"][0]["Paused"],
                    cmd == "FilePause"
                )
            }
        }
        assert_eq!(rpc("listgroups", json!([])).await["result"], json!([]));
        let h = rpc("history", json!([false])).await;
        assert_eq!(h["result"][0]["Status"], "DELETED/MANUAL");
        assert!(api.engine.list_orphans().unwrap().is_empty());
        assert_eq!(h["result"][0]["Name"], "changed");
        assert_eq!(h["result"][0]["DupeMode"], "ALL");
        assert_eq!(h["result"][0]["DupeScore"], 133);
        assert_eq!(
            h["result"][0]["Parameters"][1],
            json!({"Name":"Sort:Category","Value":"movies"})
        );
        for (cmd, param) in [
            ("HistorySetName", "renamed"),
            ("HistorySetCategory", "audio"),
            ("HistorySetParameter", "Sort:Category=audio"),
            ("HistorySetDupeScore", "90"),
            ("HistorySetDupeMode", "FORCE"),
            ("HistoryReturn", ""),
        ] {
            assert_eq!(
                rpc("editqueue", json!([cmd, param, [id]])).await["result"],
                true,
                "{cmd}"
            );
        }
        let group = &rpc("listgroups", json!([])).await["result"][0];
        assert_eq!(group["NZBName"], "renamed");
        assert_eq!(group["Category"], "audio");
        assert_eq!(group["Priority"], 50);
        assert_eq!(group["DupeScore"], 90);
        assert_eq!(group["DupeMode"], "FORCE");
        assert_eq!(group["Parameters"][1]["Value"], "audio");
        assert_eq!(
            rpc(
                "editqueue",
                json!(["GroupSetParameter", "Sort:Secret=never", [id]])
            )
            .await["result"],
            false
        );
        for cmd in ["GroupDupeDelete", "HistoryDelete"] {
            assert_eq!(
                rpc("editqueue", json!([cmd, 0, "", [id]])).await["result"],
                true,
                "{cmd}"
            );
        }
        assert_eq!(rpc("history", json!([false])).await["result"], json!([]));
        assert_eq!(
            rpc("history", json!([true])).await["result"][0]["DeleteStatus"],
            "DUPE"
        );
        assert_eq!(
            rpc("editqueue", json!(["HistoryFinalDelete", "", [id]])).await["result"],
            true
        );
        assert_eq!(rpc("history", json!([true])).await["result"], json!([]));
        assert!(api.engine.get_job(&original.nzo_id).unwrap().is_none());
        assert!(!original.work_dir.exists());
        let again = rpc(
            "append",
            json!([
                "second.nzb",
                STANDARD.encode(sample_nzb()),
                "",
                0,
                false,
                true
            ]),
        )
        .await;
        let second = again["result"].as_i64().unwrap();
        assert!(second > 0);
        for (cmd, param) in [
            ("GroupSetParameter", "Sort:Type=music"),
            ("GroupDelete", ""),
            ("HistoryRedownload", ""),
        ] {
            assert_eq!(
                rpc("editqueue", json!([cmd, param, [second]])).await["result"],
                true,
                "{cmd}"
            );
        }
        let new_group = &rpc("listgroups", json!([])).await["result"][0];
        assert_eq!(new_group["NZBID"], second);
        assert_eq!(new_group["Parameters"][0]["Value"], "music");
        assert_eq!(rpc("history", json!([false])).await["result"], json!([]));
        for bad in [
            json!(0),
            json!(-1),
            json!("2"),
            json!(1.5),
            json!(2147483648u64),
        ] {
            assert!(
                rpc("editqueue", json!(["GroupFinalDelete", 0, "", bad])).await["error"]
                    .is_object()
            );
        }
        assert_eq!(
            rpc("editqueue", json!(["GroupFinalDelete", 0, "", second])).await["result"],
            true
        );
        assert_eq!(rpc("history", json!([false])).await["result"], json!([]));
        assert_eq!(rpc("listgroups", json!([])).await["result"], json!([]));
        let third = rpc(
            "append",
            json!([
                "third.nzb",
                STANDARD.encode(sample_nzb()),
                "",
                0,
                false,
                true
            ]),
        )
        .await["result"]
            .clone();
        let retired = api.engine.list_active_jobs().unwrap().pop().unwrap();
        let mut post = retired.clone();
        post.status = nzbrush_core::state::JobStatus::Verifying;
        post.paused = false;
        api.engine.state_store().update_job_progress(&post).unwrap();
        let request =
            edit::parse(json!(["GroupMoveTop", "", [third]]).as_array().unwrap()).unwrap();
        assert!(!edit::apply(&api.engine, request, false).unwrap_or(false));
        api.engine
            .state_store()
            .update_job_progress(&retired)
            .unwrap();
        assert_eq!(
            rpc("editqueue", json!(["GroupDelete", "", [third]])).await["result"],
            true
        );
        api.engine.state_store().purge_history().unwrap();
        assert!(api.engine.list_orphans().unwrap().is_empty());
        api.engine.queue_repair().unwrap();
        assert!(!retired.work_dir.exists());
        assert!(api.engine.get_job(&retired.nzo_id).unwrap().is_none());
        assert!(api.engine.list_active_jobs().unwrap().is_empty());
        for (cmd, paused) in [("pausedownload", true), ("resumedownload", false)] {
            assert_eq!(rpc(cmd, json!([])).await["result"], true);
            assert_eq!(
                rpc("status", json!([])).await["result"]["DownloadPaused"],
                paused
            );
        }
    }

    #[tokio::test]
    async fn rpc_paused_size_counts_only_remaining_bytes_and_history_parameters_are_safe() {
        let api = TestApiHarness::new(false).await;
        let engine = &api.engine;
        let added = engine
            .add_nzb_bytes("large.nzb", sample_nzb().as_bytes(), Default::default())
            .await
            .unwrap();
        let mut job = engine.get_job(&added.nzo_ids[0]).unwrap().unwrap();
        job.bytes_total = (1_u64 << 32) + 65536;
        job.bytes_downloaded = 1024;
        job.status = nzbrush_core::state::JobStatus::Paused;
        job.paused = true;
        engine.update_job_record(&job).unwrap();
        let groups = read_rpc(engine, "listgroups", false).unwrap();
        assert_eq!(groups[0]["ActiveDownloads"], 0);
        let id = groups[0]["NZBID"].as_i64().unwrap();
        assert_eq!(
            i64::from(engine.rpc_append_id(&job.nzo_id, Some("abc123")).unwrap()),
            id
        );
        job.status = nzbrush_core::state::JobStatus::Downloading;
        job.paused = false;
        engine.update_job_record(&job).unwrap();
        let active = read_rpc(engine, "listgroups", false).unwrap();
        assert_eq!(active[0]["ActiveDownloads"], 1);
        assert_eq!(active[0]["Parameters"][0]["Value"], "abc123");
        assert_eq!(groups[0]["PausedSizeHi"], 1);
        assert_eq!(groups[0]["PausedSizeLo"], 64512);
        assert_eq!(groups[0]["PausedSizeMB"], 4096);
        let mut rec =
            crate::handlers::tests::test_history_record("done", "sample", "Completed", 1700000000);
        rec.path = "/download/done".into();
        rec.storage = "/download/done/movie.mkv".into();
        rec.password = Some("synthetic-secret".into());
        engine.upsert_history_record(&rec).unwrap();
        let history = read_rpc(engine, "history", false).unwrap();
        assert_eq!(history[0]["Parameters"], json!([]));
        assert_eq!(history[0]["FinalDir"], "/download/done");
        assert_eq!(history[0]["MoveStatus"], "SUCCESS");
        assert_eq!(history[0]["DeleteStatus"], "NONE");
        assert_eq!(history[0]["ParStatus"], "NONE");
        assert!(!history.to_string().contains("synthetic-secret"));
        engine.update_config(|cfg| {
            cfg.categories.push(nzbrush_core::config::CategoryConfig {
                name: "shows".into(),
                dir: "shows*".into(),
                ..Default::default()
            })
        });
        rec.category = "shows".into();
        engine.upsert_history_record(&rec).unwrap();
        let flat = read_rpc(engine, "history", false).unwrap();
        assert_eq!(flat[0]["DestDir"], "");
        assert_eq!(flat[0]["FinalDir"], "");
        rec.nzo_id = job.nzo_id.clone();
        rec.completed += 1;
        rec.status = "Failed".into();
        engine.upsert_history_record(&rec).unwrap();
        let history = read_rpc(engine, "history", false).unwrap();
        assert_eq!(history[0]["Parameters"], active[0]["Parameters"]);
        assert_eq!(history[0]["NZBID"], id);
        assert_eq!(history[0]["Status"], "FAILURE/HEALTH");
        assert_eq!(history[0]["ParStatus"], "FAILURE");
    }
}
