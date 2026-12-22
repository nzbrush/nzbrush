use super::{
    build_shared_runtime_fields, format_speed, process_uptime, run_blocking_api, API_VERSION,
};
use crate::web_api;
use axum::http::StatusCode;
use nzbrush_core::config::{collect_config_secrets, redact_url_secrets, scrub_secrets_in_text};
use nzbrush_engine::engine::NzbEngine;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::sync::Arc;

pub(super) fn sqlite_storage_to_json(m: &nzbrush_core::state::SqliteStorageMetrics) -> Value {
    json!({
        "main_bytes": m.main_bytes,
        "wal_bytes": m.wal_bytes,
        "page_size": m.page_size,
        "page_count": m.page_count,
        "freelist_count": m.freelist_count,
        "allocated_bytes": m.allocated_bytes(),
        "live_bytes": m.live_bytes(),
        "freelist_bytes": m.freelist_bytes(),
        "freelist_ratio": m.freelist_ratio(),
    })
}

fn pct_rate(part: u64, total: u64) -> Option<f64> {
    if total == 0 {
        None
    } else {
        let pct = (part as f64 / total as f64) * 100.0;
        Some((pct * 100.0).round() / 100.0)
    }
}

pub(super) async fn handle_status(
    engine: Arc<NzbEngine>,
    full: bool,
    uptime_secs: u64,
) -> (StatusCode, Value) {
    let op = if full { "fullstatus" } else { "status" };
    run_blocking_api(op, move || handle_status_sync(&engine, full, uptime_secs)).await
}

fn handle_status_sync(engine: &NzbEngine, full: bool, uptime_secs: u64) -> (StatusCode, Value) {
    let cfg = engine.config_snapshot();
    let secrets = collect_config_secrets(&cfg);
    let diag = engine.diagnostics();
    let active_jobs = engine.list_active_jobs().unwrap_or_default();
    let warnings: Vec<_> = engine
        .list_warnings()
        .unwrap_or_default()
        .into_iter()
        .map(|mut w| {
            w.text = scrub_secrets_in_text(&w.text, &secrets);
            w
        })
        .collect();
    let (_, mut obj) = build_shared_runtime_fields(&cfg, &diag, warnings.len());

    let stats_by_name: HashMap<String, _> = engine
        .server_stats()
        .into_iter()
        .map(|s| (s.server_name.clone(), s))
        .collect();
    let live_by_name = engine.server_runtime_metrics();
    let pipelines = full.then(|| engine.provider_pipeline_status());
    let decisions = full.then(|| engine.provider_adaptive_decisions());
    let total_provider_bytes: u64 = cfg
        .servers
        .iter()
        .map(|s| stats_by_name.get(&s.name).map_or(0, |st| st.bytes_total))
        .fold(0u64, u64::saturating_add);
    let servers_status: Vec<Value> = cfg
        .servers
        .iter()
        .map(|s| {
            let st = stats_by_name.get(&s.name);
            let err_str = st
                .and_then(|st| st.last_error.as_deref())
                .map(|e| scrub_secrets_in_text(e, &secrets))
                .unwrap_or_default();
            let articles_tried = st.map_or(0, |st| st.articles_tried);
            let articles_success = st.map_or(0, |st| st.articles_success);
            let articles_missing = st.map_or(0, |st| st.articles_missing);
            let articles_unclassified = st.map_or(0, |st| st.articles_unclassified);
            let articles_failed = st.map_or(0, |st| st.articles_failed);
            let articles_other_errors = articles_failed
                .saturating_sub(articles_missing)
                .saturating_sub(articles_unclassified);
            let bytes_total = st.map_or(0, |st| st.bytes_total);
            let (active_conn, idle_conn, srv_bps) =
                live_by_name.get(&s.name).copied().unwrap_or((0, 0, 0));
            let mut row = json!({
                "servername": s.name,
                "displayname": s.display_name,
                "serveractive": s.enabled,
                "serveractiveconn": active_conn,
                "serveridleconn": idle_conn,
                "servertotalconn": s.connections,
                "serverconnections": [],
                "serverssl": if s.ssl { 1 } else { 0 },
                "serversslinfo": "",
                "serveripaddress": Value::Null,
                "servercanonname": Value::Null,
                "serverwarning": "",
                "servererror": err_str,
                "serverpriority": s.priority,
                "serveroptional": if s.optional { 1 } else { 0 },
                "serverbps": srv_bps.to_string(),
                "articles_tried": articles_tried,
                "articles_success": articles_success,
                "articles_missing": articles_missing,
                "articles_unclassified": articles_unclassified,
                "articles_failed": articles_failed,
                "articles_other_errors": articles_other_errors,
                "articles_transport_errors": articles_other_errors,
                "completion_rate_pct": pct_rate(articles_success, articles_tried),
                "missing_rate_pct": pct_rate(articles_missing, articles_tried),
                "error_rate_pct": pct_rate(articles_other_errors, articles_tried),
                "unclassified_rate_pct": pct_rate(articles_unclassified, articles_tried),
                "bytes_total": bytes_total,
                "traffic_share_pct": pct_rate(bytes_total, total_provider_bytes),
            });
            if let Some(pipeline) = pipelines.as_ref().and_then(|all| all.get(&s.name)) {
                row["pipeline"] = json!(pipeline);
            }
            if let Some(all) = &decisions {
                row["adaptive_decisions"] =
                    json!(all.get(&s.name).map(Vec::as_slice).unwrap_or_default());
            }
            row
        })
        .collect();
    let (dl_bench, comp_bench) = engine.last_benchmarks();
    let active_config_path = engine
        .config_path()
        .unwrap_or_else(|| cfg.admin_dir.join("nzbrush.toml"));
    let folders: Vec<String> = active_jobs
        .iter()
        .map(|j| scrub_secrets_in_text(&j.name, &secrets))
        .collect();
    let admin_str = cfg.admin_dir.to_string_lossy();
    let local_tz = nzbrush_core::schedule::local_timezone();
    let pending_restart_fields = engine.pending_restart_fields();
    let cli_overridden_fields = engine.cli_overridden_fields();
    let sqlite_storage = engine
        .sqlite_storage_metrics()
        .ok()
        .map(|m| sqlite_storage_to_json(&m));

    obj.extend(json_map! {
        "uptime": process_uptime(uptime_secs),
        "commit_id": option_env!("NZBRUSH_GIT_COMMIT"),
        "color_scheme": cfg.ui_color_scheme,
        "ui_theme": cfg.ui_theme,
        "confighelpuri": "",
        "pid": std::process::id(),
        "active_lang": cfg.language,
        "rtl": false,
        "timezone": local_tz.iana_name().unwrap_or("Local"),
        "my_lcldata": admin_str,
        "my_home": admin_str,
        "webdir": "",
        "url_base": cfg.url_base,
        "windows": cfg!(target_os = "windows"),
        "macos": cfg!(target_os = "macos"),
        "power_options": false,
        "pp_pause_event": diag.pp_paused,
        "new_release": Value::Null,
        "new_rel_url": Value::Null,
        "cache_buster": API_VERSION,
        "logfile": cfg.log_file_path().to_string_lossy(),
        "log_output_mode": engine.log_output_mode(),
        "log_to_file": cfg.logging.log_to_file,
        "log_format": cfg.logging.log_format.as_str(),
        "max_log_size": cfg.logging.clamped_max_log_size(),
        "log_backups": cfg.logging.clamped_log_backups(),
        "weblogfile": Value::Null,
        "loglevel": engine.log_level().to_string(),
        "folders": folders,
        "configfn": active_config_path.to_string_lossy(),
        "configfn_explicit": engine.config_path().is_some(),
        "warnings": warnings,
        "delayed_assembler": 0,
        "loadavg": "",
        "pystone": Value::Null,
        "downloaddir": cfg.download_dir.to_string_lossy(),
        "downloaddirspeed": dl_bench.as_ref().map(|b| b.write_mb_s),
        "download_benchmark": dl_bench,
        "completedir": cfg.complete_dir.to_string_lossy(),
        "completedirspeed": comp_bench.as_ref().map(|b| b.write_mb_s),
        "complete_benchmark": comp_bench,
        "internetbandwidth": Value::Null,
        "active_socks5_proxy": cfg.proxy.socks5_url.as_deref().map(redact_url_secrets),
        "proxy": web_api::proxy_to_safe_json(&cfg.proxy),
        "localipv4": engine.effective_host(),
        "port": engine.effective_port(),
        "publicipv4": Value::Null,
        "ipv6": Value::Null,
        "dnslookup": false,
        "servers": servers_status,
        "active_connections": diag.active_connections,
        "queue_count": active_jobs.len(),
        "last_pause_reason": diag.last_pause_reason,
        "speed": format_speed(diag.current_bytes_per_sec),
        "expiry_warnings": diag.expiry_warnings,
        "startup_repair_pending": engine.startup_repair_pending(),
        "pending_restart": !pending_restart_fields.is_empty(),
        "pending_restart_fields": pending_restart_fields,
        "cli_overridden_fields": cli_overridden_fields,
        "sqlite_storage": sqlite_storage,
    });

    if full {
        // The status tab fetches just one queue slot for the header.
        let mut pressure = json!(engine.download_pressure());
        if let Some(rows) = pressure.as_array_mut() {
            for row in rows {
                if let Some(index) = active_jobs
                    .iter()
                    .position(|job| row["nzo_id"].as_str() == Some(job.nzo_id.as_str()))
                {
                    row["filename"] = json!(folders[index]);
                }
            }
        }
        obj.insert("download_pressure".into(), pressure);
        obj.insert(
            "diagnostics".into(),
            serde_json::to_value(&diag).unwrap_or(Value::Null),
        );
    }
    (StatusCode::OK, json!({ "status": Value::Object(obj) }))
}

pub(super) fn format_date_key_in_tz(ts: jiff::Timestamp, tz: &jiff::tz::TimeZone) -> String {
    let d = tz.to_datetime(ts).date();
    format!("{:04}-{:02}-{:02}", d.year(), d.month(), d.day())
}

pub(super) fn local_today_key() -> String {
    format_date_key_in_tz(
        jiff::Timestamp::now(),
        &nzbrush_core::schedule::local_timezone(),
    )
}

/// `server_stats` endpoint exposing per-server byte totals, daily breakdown, and `articles_failed` counters.
pub(super) async fn handle_server_stats(
    engine: Arc<NzbEngine>,
    series: bool,
) -> (StatusCode, Value) {
    run_blocking_api("server_stats", move || {
        if series {
            let names = engine
                .config_snapshot()
                .servers
                .into_iter()
                .map(|s| s.name)
                .collect();
            return (
                StatusCode::OK,
                super::volumes::render(&engine, names, None, true).unwrap_or_default(),
            );
        }
        handle_server_stats_sync(&engine)
    })
    .await
}

fn handle_server_stats_sync(engine: &NzbEngine) -> (StatusCode, Value) {
    let secrets = collect_config_secrets(&engine.config_snapshot());
    let stats = engine.server_stats();
    let today = local_today_key();
    let day_map = |val: u64| Map::from_iter([(today.clone(), json!(val))]);
    let mut servers_map = Map::new();
    let mut grand_total = 0u64;
    let mut grand_day = 0u64;
    let mut grand_week = 0u64;
    let mut grand_month = 0u64;
    for s in stats {
        grand_total = grand_total.saturating_add(s.bytes_total);
        grand_day = grand_day.saturating_add(s.bytes_day);
        grand_week = grand_week.saturating_add(s.bytes_week);
        grand_month = grand_month.saturating_add(s.bytes_month);
        let avail_pct = if s.articles_tried == 0 {
            100.0
        } else {
            ((s.articles_tried.saturating_sub(s.articles_failed)) as f64 / s.articles_tried as f64)
                * 100.0
        };
        let articles_other_errors = s
            .articles_failed
            .saturating_sub(s.articles_missing)
            .saturating_sub(s.articles_unclassified);
        servers_map.insert(
            s.server_name.clone(),
            json!({
                "total": s.bytes_total,
                "day": s.bytes_day,
                "week": s.bytes_week,
                "month": s.bytes_month,
                "daily": day_map(s.bytes_day),
                "articles_tried": day_map(s.articles_tried),
                "articles_success": s.articles_success,
                "articles_failed": day_map(s.articles_failed),
                "articles_missing": s.articles_missing,
                "articles_unclassified": s.articles_unclassified,
                "articles_other_errors": articles_other_errors,
                "articles_transport_errors": articles_other_errors,
                "availability": (avail_pct * 100.0).round() / 100.0,
                "last_error": s.last_error.as_deref().map(|e| scrub_secrets_in_text(e, &secrets)),
            }),
        );
    }
    (
        StatusCode::OK,
        json!({
            "total": grand_total,
            "day": grand_day,
            "week": grand_week,
            "month": grand_month,
            "servers": servers_map,
        }),
    )
}

/// `telemetry_history` endpoint returning the bounded 15-minute in-memory telemetry ring buffer.
pub(super) fn handle_telemetry_history(engine: &NzbEngine) -> (StatusCode, Value) {
    let samples = engine.telemetry_history();
    (
        StatusCode::OK,
        json!({
            "status": true,
            "interval_secs": 5,
            "capacity": nzbrush_engine::engine::TELEMETRY_RING_CAPACITY,
            "samples": samples,
        }),
    )
}
