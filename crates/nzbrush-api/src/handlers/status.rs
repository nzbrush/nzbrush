use super::{
    compute_speedlimit_display, effective_speedlimit_bps, estimate_cache_art, format_disk_norm,
    format_pause_int, format_short_bytes, format_speed, process_uptime, query_disk_space_gb,
    API_VERSION,
};
use crate::web_api;
use axum::http::StatusCode;
use nzbrush_core::config::{redact_url_secrets, redact_urls_in_text};
use nzbrush_engine::engine::NzbEngine;
use serde_json::{json, Map, Value};
use std::collections::HashMap;

pub(super) fn handle_status(engine: &NzbEngine, full: bool) -> (StatusCode, Value) {
    let cfg = engine.config_snapshot();
    let diag = engine.diagnostics();
    let active_jobs = engine.list_active_jobs().unwrap_or_default();
    let warnings: Vec<_> = engine
        .list_warnings()
        .unwrap_or_default()
        .into_iter()
        .map(|mut w| {
            w.text = redact_urls_in_text(&w.text);
            w
        })
        .collect();
    let (free1_gb, total1_gb) = query_disk_space_gb(&cfg.download_dir);
    let (free2_gb, total2_gb) = if cfg.complete_dir == cfg.download_dir {
        (free1_gb, total1_gb)
    } else {
        query_disk_space_gb(&cfg.complete_dir)
    };
    let effective_limit_bps = effective_speedlimit_bps(&cfg, diag.bandwidth_limit_bps);
    let speedlimit_display = compute_speedlimit_display(&cfg, effective_limit_bps);
    let have_quota = cfg.quota_size_bytes > 0;
    let left_quota_bytes = if have_quota {
        cfg.quota_size_bytes
            .saturating_sub(diag.total_bytes_downloaded)
    } else {
        0
    };
    let stats_by_name: HashMap<String, _> = engine
        .server_stats()
        .into_iter()
        .map(|s| (s.server_name.clone(), s))
        .collect();
    let live_by_name = engine.server_runtime_metrics();
    let servers_status: Vec<Value> = cfg
        .servers
        .iter()
        .map(|s| {
            let err_str = stats_by_name
                .get(&s.name)
                .and_then(|st| st.last_error.as_deref())
                .map(redact_urls_in_text)
                .unwrap_or_default();
            let (active_conn, idle_conn, srv_bps) =
                live_by_name.get(&s.name).copied().unwrap_or((0, 0, 0));
            json!({
                "servername": s.name,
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
            })
        })
        .collect();
    let (dl_bench, comp_bench) = engine.last_benchmarks();
    let active_config_path = engine
        .config_path()
        .unwrap_or_else(|| cfg.admin_dir.join("nzbrush.toml"));
    let pause_int = format_pause_int(diag.pause_remaining_secs);
    let folders: Vec<String> = active_jobs.iter().map(|j| j.name.clone()).collect();
    let mut obj = Map::new();
    obj.insert("uptime".into(), json!(process_uptime()));
    obj.insert("color_scheme".into(), json!(cfg.ui_color_scheme));
    obj.insert("confighelpuri".into(), json!(""));
    obj.insert("pid".into(), json!(std::process::id()));
    obj.insert("active_lang".into(), json!(cfg.language));
    obj.insert("rtl".into(), json!(false));
    obj.insert(
        "timezone".into(),
        json!(nzbrush_core::schedule::local_timezone()
            .iana_name()
            .unwrap_or("Local")),
    );
    obj.insert("my_lcldata".into(), json!(cfg.admin_dir.to_string_lossy()));
    obj.insert("my_home".into(), json!(cfg.admin_dir.to_string_lossy()));
    obj.insert("webdir".into(), json!(""));
    obj.insert("url_base".into(), json!(cfg.url_base));
    obj.insert("windows".into(), json!(cfg!(target_os = "windows")));
    obj.insert("macos".into(), json!(cfg!(target_os = "macos")));
    obj.insert("power_options".into(), json!(false));
    obj.insert("pp_pause_event".into(), json!(diag.pp_paused));
    obj.insert("new_release".into(), Value::Null);
    obj.insert("new_rel_url".into(), Value::Null);
    obj.insert("cache_buster".into(), json!(API_VERSION));
    obj.insert("version".into(), json!(API_VERSION));
    obj.insert("paused".into(), json!(diag.global_paused));
    obj.insert("pause_int".into(), json!(pause_int));
    obj.insert("pause_until".into(), json!(diag.pause_until_ts));
    obj.insert(
        "paused_all".into(),
        json!(diag.global_paused && diag.pp_paused),
    );
    obj.insert("pp_paused".into(), json!(diag.pp_paused));
    obj.insert("diskspace1".into(), json!(format!("{free1_gb:.2}")));
    obj.insert("diskspace1_norm".into(), json!(format_disk_norm(free1_gb)));
    obj.insert("diskspace2".into(), json!(format!("{free2_gb:.2}")));
    obj.insert("diskspace2_norm".into(), json!(format_disk_norm(free2_gb)));
    obj.insert("diskspacetotal1".into(), json!(format!("{total1_gb:.2}")));
    obj.insert("diskspacetotal2".into(), json!(format!("{total2_gb:.2}")));
    obj.insert("speedlimit".into(), json!(speedlimit_display));
    obj.insert(
        "speedlimit_abs".into(),
        json!(effective_limit_bps.to_string()),
    );
    obj.insert("have_warnings".into(), json!(warnings.len().to_string()));
    obj.insert("finishaction".into(), Value::Null);
    obj.insert(
        "quota".into(),
        json!(format_short_bytes(cfg.quota_size_bytes)),
    );
    obj.insert("have_quota".into(), json!(have_quota));
    obj.insert(
        "left_quota".into(),
        json!(format_short_bytes(left_quota_bytes)),
    );
    obj.insert(
        "cache_art".into(),
        json!(estimate_cache_art(diag.current_cache_bytes)),
    );
    obj.insert(
        "cache_size".into(),
        json!(format_short_bytes(diag.current_cache_bytes as u64)),
    );
    obj.insert(
        "logfile".into(),
        json!(cfg.log_file_path().to_string_lossy()),
    );
    obj.insert("log_output_mode".into(), json!(engine.log_output_mode()));
    obj.insert("log_to_file".into(), json!(cfg.logging.log_to_file));
    obj.insert("log_format".into(), json!(cfg.logging.log_format.as_str()));
    obj.insert(
        "max_log_size".into(),
        json!(cfg.logging.clamped_max_log_size()),
    );
    obj.insert(
        "log_backups".into(),
        json!(cfg.logging.clamped_log_backups()),
    );
    obj.insert("weblogfile".into(), Value::Null);
    obj.insert("loglevel".into(), json!(engine.log_level().to_string()));
    obj.insert("folders".into(), json!(folders));
    obj.insert(
        "configfn".into(),
        json!(active_config_path.to_string_lossy()),
    );
    obj.insert(
        "configfn_explicit".into(),
        json!(engine.config_path().is_some()),
    );
    obj.insert("warnings".into(), json!(warnings));
    obj.insert("delayed_assembler".into(), json!(0));
    obj.insert("loadavg".into(), json!(""));
    obj.insert("pystone".into(), Value::Null);
    obj.insert(
        "downloaddir".into(),
        json!(cfg.download_dir.to_string_lossy()),
    );
    obj.insert(
        "downloaddirspeed".into(),
        json!(dl_bench.as_ref().map(|b| b.write_mb_s)),
    );
    obj.insert("download_benchmark".into(), json!(dl_bench));
    obj.insert(
        "completedir".into(),
        json!(cfg.complete_dir.to_string_lossy()),
    );
    obj.insert(
        "completedirspeed".into(),
        json!(comp_bench.as_ref().map(|b| b.write_mb_s)),
    );
    obj.insert("complete_benchmark".into(), json!(comp_bench));
    obj.insert("internetbandwidth".into(), Value::Null);
    obj.insert(
        "active_socks5_proxy".into(),
        json!(cfg.proxy.socks5_url.as_deref().map(redact_url_secrets)),
    );
    obj.insert("proxy".into(), web_api::proxy_to_safe_json(&cfg.proxy));
    obj.insert("localipv4".into(), json!(cfg.host));
    obj.insert("publicipv4".into(), Value::Null);
    obj.insert("ipv6".into(), Value::Null);
    obj.insert("dnslookup".into(), json!(false));
    obj.insert("servers".into(), Value::Array(servers_status));
    obj.insert("active_connections".into(), json!(diag.active_connections));
    obj.insert("queue_count".into(), json!(active_jobs.len()));
    obj.insert(
        "download_dir".into(),
        json!(cfg.download_dir.to_string_lossy()),
    );
    obj.insert(
        "complete_dir".into(),
        json!(cfg.complete_dir.to_string_lossy()),
    );
    obj.insert("last_pause_reason".into(), json!(diag.last_pause_reason));
    obj.insert(
        "kbpersec".into(),
        json!(format!("{:.2}", diag.current_bytes_per_sec / 1024.0)),
    );
    obj.insert(
        "speed".into(),
        json!(format_speed(diag.current_bytes_per_sec)),
    );
    obj.insert("expiry_warnings".into(), json!(diag.expiry_warnings));
    if full {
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
pub(super) fn handle_server_stats(engine: &NzbEngine) -> (StatusCode, Value) {
    let stats = engine.server_stats();
    let today = local_today_key();
    let mut servers_map = serde_json::Map::new();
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
        let mut daily = Map::new();
        daily.insert(today.clone(), json!(s.bytes_day));
        let mut articles_tried = Map::new();
        articles_tried.insert(today.clone(), json!(s.articles_tried));
        let mut articles_failed = Map::new();
        articles_failed.insert(today.clone(), json!(s.articles_failed));
        servers_map.insert(
            s.server_name.clone(),
            json!({
                "total": s.bytes_total,
                "day": s.bytes_day,
                "week": s.bytes_week,
                "month": s.bytes_month,
                "daily": daily,
                "articles_tried": articles_tried,
                "articles_success": s.articles_success,
                "articles_failed": articles_failed,
                "availability": (avail_pct * 100.0).round() / 100.0,
                "last_error": s.last_error.as_deref().map(redact_urls_in_text),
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
