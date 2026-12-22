pub(super) mod clients;
mod entities;
mod lists;
mod read;
mod schema;

pub(super) use entities::{
    handle_del_category, handle_del_server, handle_set_category, handle_set_server,
};
pub(super) use read::handle_get_config;
pub(super) use schema::handle_settings_schema;
#[cfg(test)]
pub(crate) use schema::{declared_keys, EXCLUDED as SCHEMA_EXCLUDED};

use super::{
    format_bandwidth_max, parse_byte_size_with_units, parse_log_level_param, parse_speed_limit_spec,
};
use crate::web_api::{self, parse_bool_param};
use crate::ApiState;
use axum::http::StatusCode;
use entities::{handle_set_config_category, handle_set_config_server};
use nzbrush_core::config::{
    mask_secret, redact_url_secrets, DupAction, EncryptedArchivePolicy, InetExposure, LogFormat,
    LoggingConfig, PostProcessLevel, QuotaPeriod, UnwantedExtAction, SECRET_MASK,
};
use nzbrush_engine::engine::NzbEngine;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use uuid::Uuid;

fn misc_ok(key: &str, val: impl Serialize) -> (StatusCode, Value) {
    (
        StatusCode::OK,
        json!({ "status": true, "config": { "misc": { key: val } } }),
    )
}

fn bad_request(msg: impl Into<String>) -> (StatusCode, Value) {
    (
        StatusCode::BAD_REQUEST,
        json!({ "status": false, "error": msg.into() }),
    )
}

pub(super) fn handle_set_config(
    state: &ApiState,
    params: &HashMap<String, String>,
    local: bool,
) -> (StatusCode, Value) {
    let engine = &state.engine;
    let section = params
        .get("section")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();

    if section == "servers" {
        return handle_set_config_server(engine, params);
    }
    if section == "categories" {
        return handle_set_config_category(engine, params);
    }

    let keyword = params
        .get("keyword")
        .or_else(|| params.get("name"))
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let value = params.get("value").map(|s| s.as_str()).unwrap_or("");

    if section == "logging"
        || (section.is_empty()
            && matches!(
                keyword.as_str(),
                "log_level"
                    | "max_log_size"
                    | "log_backups"
                    | "log_to_file"
                    | "log_format"
                    | "log_dir"
            ))
    {
        return handle_set_config_logging(engine, "logging", &keyword, value);
    }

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
        "bandwidth_perc" => {
            if let Ok(pct_raw) = value.trim().parse::<u8>() {
                let pct = pct_raw.min(100);
                let cfg_snap = engine.config_snapshot();
                let eff = if pct == 0 || cfg_snap.bandwidth_max_bps == 0 {
                    0
                } else {
                    ((cfg_snap.bandwidth_max_bps as u128 * pct as u128) / 100) as u64
                };
                engine.set_speed_limit_spec(eff, Some(pct));
                return misc_ok("bandwidth_perc", pct);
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
        "socks5_proxy_url" => {
            let v = value.trim();
            let current = engine.config_snapshot().proxy.socks5_url;
            let resolved = if v.is_empty() {
                Ok(None)
            } else if v.contains(SECRET_MASK) {
                web_api::rehydrate_masked_url(v, current.as_deref(), false).map(Some)
            } else {
                Ok(Some(v.to_string()))
            }
            .and_then(|opt| {
                if let Some(ref s) = opt {
                    web_api::validate_socks5_proxy_url(s)?;
                }
                Ok(opt)
            });
            match resolved {
                Ok(next) => engine.update_config(|c| c.proxy.socks5_url = next),
                Err(msg) => return bad_request(msg),
            }
            let effective = engine
                .config_snapshot()
                .proxy
                .socks5_url
                .as_deref()
                .map(redact_url_secrets)
                .unwrap_or_default();
            return misc_ok("socks5_proxy_url", effective);
        }
        "nscript_parameters" => {
            let v = value.to_string();
            engine.update_config(|c| c.nscript_parameters = v.clone());
            let sec_key = match section.as_str() {
                "ncenter" => "ncenter",
                "misc" => "misc",
                _ => "nscript",
            };
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { sec_key: { "nscript_parameters": v } } }),
            );
        }
        "disable_web_login" if value == "1" => {
            // Clearing just one field can invalidate the session before the next request.
            let result = engine.try_update_config_with(|cfg| {
                let changed = !cfg.web_username.is_empty() || !cfg.web_password.is_empty();
                cfg.web_username.clear();
                cfg.web_password.clear();
                Ok::<_, SaveError>(changed)
            });
            return match result {
                Ok(changed) => {
                    if changed {
                        state.invalidate_web_logins();
                    }
                    misc_ok("has_web_login", false)
                }
                Err(SaveError(status, body)) => (status, body),
            };
        }
        "web_username" => {
            let u = value.trim().to_string();
            let changed = engine.config_snapshot().web_username != u;
            engine.update_config(|c| c.web_username = u.clone());
            if changed {
                state.invalidate_web_logins();
            }
            return misc_ok("web_username", u);
        }
        "web_password" => {
            if value != SECRET_MASK {
                let pw = value.to_string();
                let changed = engine.config_snapshot().web_password != pw;
                engine.update_config(|c| c.web_password = pw);
                if changed {
                    state.invalidate_web_logins();
                }
            }
            let snap = engine.config_snapshot();
            return (
                StatusCode::OK,
                json!({
                    "status": true,
                    "config": {
                        "misc": {
                            "web_password": mask_secret(&snap.web_password),
                            "has_web_login": !snap.web_username.trim().is_empty() && !snap.web_password.is_empty(),
                        }
                    }
                }),
            );
        }
        "rotate_api_key" => {
            let new_key = Uuid::new_v4().simple().to_string();
            engine.update_config(|c| c.api_key = new_key.clone());
            return (
                StatusCode::OK,
                json!({ "status": true, "api_key": new_key }),
            );
        }
        "rotate_nzb_key" => {
            let new_key = Uuid::new_v4().simple().to_string();
            engine.update_config(|c| c.nzb_key = new_key.clone());
            return (
                StatusCode::OK,
                json!({ "status": true, "nzb_key": new_key }),
            );
        }
        _ => return save_misc(engine, &keyword, value, local),
    }
    bad_request("Invalid config value")
}

struct SaveError(StatusCode, Value);

impl From<nzbrush_core::error::NzbError> for SaveError {
    fn from(_: nzbrush_core::error::NzbError) -> Self {
        Self(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({
                "status": false, "error": "Failed to persist configuration"
            }),
        )
    }
}

// Both single settings and form submissions validate against a private snapshot
// under the same writer lock. A rejected entry must abort the entire save.
fn save_misc(engine: &NzbEngine, keyword: &str, value: &str, local: bool) -> (StatusCode, Value) {
    let batch = keyword == "batch";
    let settings = if batch {
        match serde_json::from_str::<Vec<(String, String)>>(value) {
            Ok(entries) if !entries.is_empty() && entries.len() <= 128 => entries,
            _ => return bad_request("Invalid configuration batch"),
        }
    } else {
        vec![(keyword.to_owned(), value.to_owned())]
    };
    if !local
        && settings.iter().any(|(key, _)| {
            [
                "backup_dir",
                "xff_trusted_hosts",
                "local_ranges",
                "host_whitelist",
                "enable_broadcast",
                "ssdp_broadcast_interval",
                "verify_xff_header",
                "x_frame_options",
                "frame_ancestors",
                "ipv6_staging",
                "selftest_path",
                "https_ca_pem",
                "selftest_host",
            ]
            .iter()
            .any(|k| key.trim().eq_ignore_ascii_case(k))
        })
    {
        return (
            StatusCode::FORBIDDEN,
            json!({"status":false,"error":"Local access required"}),
        );
    }
    let result = engine.try_update_config_with(|candidate| {
        let original_listener = (
            candidate.host.clone(),
            candidate.port,
            candidate.url_base.clone(),
            candidate.ipv6_hosting,
            candidate.tray_icon,
        );
        let mut reply = json!({"status": true});
        for (key, raw) in &settings {
            let (status, mut body) = apply_misc_setting(candidate, key, raw);
            if !status.is_success() {
                body["keyword"] = json!(key);
                return Err(SaveError(status, body));
            }
            if let Some(effect) = crate::web_api::setting_effect(key, candidate, engine) {
                body["effect"] = json!(effect);
                body["restart_required"] = json!(effect == "restart");
            }
            if !batch {
                reply = body;
                break;
            }
            if body["restart_required"] == true {
                reply["restart_required"] = json!(true);
            }
        }
        if settings
            .iter()
            .any(|(k, _)| matches!(k.as_str(), "quota_period" | "quota_day"))
            && candidate
                .quota_period
                .reset_at(&candidate.quota_day)
                .is_none()
        {
            let (status, body) = bad_request("Invalid quota_day");
            return Err(SaveError(status, body));
        }
        if settings.iter().any(|(k, _)| {
            matches!(
                k.as_str(),
                "unwanted_extensions" | "unwanted_extensions_mode" | "extension_allowlist"
            )
        }) && nzbrush_core::policy::extensions::ExtensionPolicy::new(candidate).is_err()
        {
            let (status, body) = bad_request("Invalid or oversized extension pattern");
            return Err(SaveError(status, body));
        }
        let cli_overridden = engine.cli_overridden_fields();
        let host_changed =
            !cli_overridden.contains(&"host") && original_listener.0 != candidate.host;
        let port_changed =
            !cli_overridden.contains(&"port") && original_listener.1 != candidate.port;
        let url_base_changed = original_listener.2 != candidate.url_base;
        if host_changed
            || port_changed
            || url_base_changed
            || original_listener.3 != candidate.ipv6_hosting
            || original_listener.4 != candidate.tray_icon
        {
            reply["restart_required"] = json!(true);
        }
        Ok(reply)
    });
    match result {
        Ok(body) => {
            if settings
                .iter()
                .any(|(key, _)| matches!(key.as_str(), "api_logging" | "log_dir"))
            {
                engine.apply_logging_config();
            }
            (StatusCode::OK, body)
        }
        Err(SaveError(status, body)) => (status, body),
    }
}

fn apply_misc_setting(
    c: &mut nzbrush_core::config::Config,
    keyword: &str,
    value: &str,
) -> (StatusCode, Value) {
    macro_rules! misc_bool {
        ($field:ident) => {
            misc_bool!($field, stringify!($field))
        };
        ($field:ident, $key:expr) => {{
            let Some(b) = web_api::parse_bool_opt(Some(value)) else {
                return bad_request("Invalid boolean value");
            };
            c.$field = b;
            return misc_ok($key, b);
        }};
    }

    macro_rules! misc_num {
        ($ty:ty, $field:ident) => {
            misc_num!($ty, $field, stringify!($field), |v: $ty| v)
        };
        ($ty:ty, $field:ident, $map:expr) => {
            misc_num!($ty, $field, stringify!($field), $map)
        };
        ($ty:ty, $field:ident, $key:expr, $map:expr) => {{
            if let Ok(raw) = value.trim().parse::<$ty>() {
                let v = ($map)(raw);
                c.$field = v;
                return misc_ok($key, v);
            }
        }};
    }

    macro_rules! misc_enum_u8 {
        ($field:ident, $map:expr) => {{
            if let Ok(raw) = value.trim().parse::<u8>() {
                let v = ($map)(raw);
                c.$field = v;
                return misc_ok(stringify!($field), v as u8);
            }
        }};
    }

    macro_rules! misc_opt_path {
        ($field:ident) => {
            misc_opt_path!($field, stringify!($field))
        };
        ($field:ident, $key:expr) => {{
            let v = value.trim();
            let opt = (!v.is_empty()).then(|| PathBuf::from(v));
            c.$field = opt;
            return misc_ok($key, v);
        }};
    }

    macro_rules! misc_req_path {
        ($field:ident) => {{
            let v = value.trim();
            if !v.is_empty() {
                c.$field = PathBuf::from(v);
                return misc_ok(stringify!($field), v);
            }
        }};
    }

    macro_rules! misc_opt_script {
        ($field:ident) => {{
            let v = value.trim();
            let opt = (!v.is_empty() && !v.eq_ignore_ascii_case("none")).then(|| v.to_string());
            let resp = opt.as_deref().unwrap_or("None").to_string();
            c.$field = opt;
            return misc_ok(stringify!($field), resp);
        }};
    }

    macro_rules! misc_csv {
        ($field:ident) => {
            misc_csv!($field, |s: &str| s.trim().to_string())
        };
        ($field:ident, $map:expr) => {{
            let list: Vec<String> = value
                .split(',')
                .map($map)
                .filter(|s| !s.is_empty())
                .collect();
            let resp = json!(list);
            c.$field = list;
            return misc_ok(stringify!($field), resp);
        }};
    }

    macro_rules! misc_str_default {
        ($field:ident, $fallback:expr) => {{
            let trimmed = value.trim();
            let next = if trimmed.is_empty() {
                $fallback.to_string()
            } else {
                trimmed.to_string()
            };
            c.$field = next.clone();
            return misc_ok(stringify!($field), next);
        }};
    }

    match keyword {
        // --- Boolean settings ---
        "log_dir" => {
            let path = value.trim();
            c.logging.log_dir = (!path.is_empty()).then(|| PathBuf::from(path));
            return misc_ok("log_dir", path);
        }
        "local_ranges" => {
            let items: Vec<_> = value
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            if items
                .iter()
                .any(|s| nzbrush_core::config::validate_local_range_entry(s).is_err())
            {
                return bad_request("Invalid local_ranges");
            }
            c.local_ranges = items;
            return misc_ok("local_ranges", &c.local_ranges);
        }
        "host_whitelist" => {
            let items: Vec<_> = value
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            if items
                .iter()
                .any(|s| nzbrush_core::config::validate_host_whitelist_entry(s).is_err())
            {
                return bad_request("Invalid host_whitelist");
            }
            c.host_whitelist = items;
            return misc_ok("host_whitelist", &c.host_whitelist);
        }
        "selftest_host" => {
            let host = value.trim().to_ascii_lowercase();
            if !host.is_empty() && !crate::web_api::network_test::valid_host(&host) {
                return bad_request("Expected a public DNS name without protocol, port or path");
            }
            c.selftest_host = host;
            return misc_ok("selftest_host", &c.selftest_host);
        }
        "enable_broadcast" => misc_bool!(enable_broadcast),
        "ssdp_broadcast_interval" => {
            let Ok(v) = value.trim().parse::<u32>() else {
                return bad_request("Invalid SSDP interval");
            };
            if !(1..=600).contains(&v) {
                return bad_request("Expected 1 to 600 seconds");
            }
            c.ssdp_broadcast_interval = v;
            return misc_ok("ssdp_broadcast_interval", v);
        }
        "verify_xff_header" => misc_bool!(verify_xff_header),
        "x_frame_options" => misc_bool!(x_frame_options),
        "frame_ancestors" => {
            let entries = value
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect::<Vec<_>>();
            let origins = match nzbrush_core::config::frame_origins(&entries) {
                Ok(list) => list,
                Err(msg) => return bad_request(msg),
            };
            c.frame_ancestors = origins;
            return misc_ok("frame_ancestors", &c.frame_ancestors);
        }
        "ipv6_staging" => misc_bool!(ipv6_staging),
        "selftest_path" => {
            let v = value.trim();
            if !crate::web_api::network_test::valid_path(v) {
                return bad_request("Expected a public file path without query or credentials");
            }
            c.selftest_path = v.into();
            return misc_ok("selftest_path", v);
        }
        "https_ca_pem" => {
            let pem = value.trim();
            if pem != c.proxy.https_ca_pem {
                if let Err(err) = nzbrush_core::config::validate_https_ca_pem(pem) {
                    return bad_request(err);
                }
                c.proxy.https_ca_pem = pem.into();
            }
            return misc_ok("https_ca_configured", !pem.is_empty());
        }
        "backup_dir" => {
            let v = value.trim();
            if !v.is_empty() && !std::path::Path::new(v).is_absolute() {
                return bad_request("Expected an absolute backup directory");
            }
            c.backup_dir = (!v.is_empty()).then(|| PathBuf::from(v));
            return misc_ok("backup_dir", v);
        }
        "quota_timezone" => {
            let zone = value.trim();
            if jiff::tz::TimeZone::get(zone).is_err() {
                return bad_request("Invalid IANA time zone");
            }
            c.quota_timezone = zone.to_string();
            return misc_ok("quota_timezone", zone);
        }
        "quota_day" => {
            c.quota_day = value.trim().to_owned();
            return misc_ok("quota_day", &c.quota_day);
        }
        "preserve_paused_state" => misc_bool!(preserve_paused_state),
        "pause_on_post_processing" => misc_bool!(pause_on_post_processing),
        "queue_complete_pers" => misc_bool!(queue_complete_pers),
        "enable_par_cleanup" => misc_bool!(enable_par_cleanup),
        "process_unpacked_par2" => misc_bool!(process_unpacked_par2),
        "enable_unrar" => misc_bool!(enable_unrar),
        "enable_7zip" => misc_bool!(enable_7zip),
        "enable_tar" => misc_bool!(enable_tar),
        "fulldisk_autoresume" => misc_bool!(fulldisk_autoresume),
        "wait_for_dfolder" => misc_bool!(wait_for_dfolder),
        "wait_ext_drive" => {
            let Ok(v) = value.trim().parse::<u32>() else {
                return bad_request("Invalid wait_ext_drive");
            };
            if !(1..=60).contains(&v) {
                return bad_request("Invalid wait_ext_drive");
            }
            c.wait_ext_drive = v;
            return misc_ok("wait_ext_drive", v);
        }
        "enable_filejoin" => misc_bool!(enable_filejoin),
        "enable_tsjoin" => misc_bool!(enable_tsjoin),
        "auto_sort" => {
            let mode = value.trim();
            if !nzbrush_core::config::valid_auto_sort(mode) {
                return bad_request("Invalid auto_sort");
            }
            c.auto_sort = mode.into();
            return misc_ok("auto_sort", mode);
        }
        "extension_allowlist" => misc_bool!(extension_allowlist),
        "permissions" => {
            let v = value.trim();
            if !v.is_empty() && nzbrush_core::config::parse_publish_permissions(v).is_none() {
                return bad_request("Invalid permissions");
            }
            c.permissions = v.into();
            return misc_ok("permissions", v);
        }
        "dupes_propercheck" => misc_bool!(dupes_propercheck),
        "warn_dupl_jobs" => misc_bool!(warn_dupl_jobs),
        "backup_for_duplicates" => misc_bool!(backup_for_duplicates),
        "enable_season_sorting" => misc_bool!(enable_season_sorting),
        "ext_rename_ignore" => misc_csv!(ext_rename_ignore),
        "max_foldername_length" => {
            let Ok(v) = value.trim().parse::<usize>() else {
                return bad_request("Invalid max_foldername_length");
            };
            if !(1..=245).contains(&v) {
                return bad_request("Invalid max_foldername_length");
            }
            c.max_foldername_length = v;
            return misc_ok("max_foldername_length", v);
        }
        "ignore_unrar_dates" => misc_bool!(ignore_unrar_dates),
        "par2_file_threads" => {
            let Ok(v) = value.trim().parse::<usize>() else {
                return bad_request("Invalid par2_file_threads");
            };
            if !(0..=64).contains(&v) {
                return bad_request("Invalid par2_file_threads");
            }
            c.par2_file_threads = v;
            return misc_ok("par2_file_threads", v);
        }
        "direct_unpack_threads" => {
            let Ok(v) = value.trim().parse::<usize>() else {
                return bad_request("Invalid direct_unpack_threads");
            };
            if !(0..=4).contains(&v) {
                return bad_request("Invalid direct_unpack_threads");
            }
            c.direct_unpack_threads = v;
            return misc_ok("direct_unpack_threads", v);
        }
        "no_penalties" => misc_bool!(no_penalties),
        "ipv6_servers" => misc_bool!(ipv6_servers),
        "outgoing_nntp_ip" => {
            let v = value.trim();
            if !v.is_empty() && v.parse::<std::net::IpAddr>().is_err() {
                return bad_request("Invalid outgoing_nntp_ip");
            }
            c.outgoing_nntp_ip = v.into();
            return misc_ok("outgoing_nntp_ip", v);
        }
        "pause_on_missing_data" => misc_bool!(pause_on_missing_data),
        "fast_fail" => misc_bool!(fast_fail),
        "req_completion_rate" => {
            let Some(v) = nzbrush_core::config::parse_completion_rate(value) else {
                return bad_request("Expected 0 or 100..200");
            };
            c.req_completion_rate = v;
            return misc_ok("req_completion_rate", v);
        }
        "direct_decode" => misc_bool!(direct_decode),
        "nomedia_marker" => {
            let v = value.trim();
            if !nzbrush_core::config::valid_media_marker(v) {
                return bad_request("Invalid nomedia_marker");
            }
            c.nomedia_marker = v.into();
            return misc_ok("nomedia_marker", v);
        }
        "rss_odd_titles" => {
            let Some(hosts) = nzbrush_core::config::rss_filename_hosts(value) else {
                return bad_request("Expected RSS hostnames only");
            };
            c.rss_odd_titles = hosts;
            return misc_ok("rss_odd_titles", &c.rss_odd_titles);
        }
        "auto_browser" => misc_bool!(auto_browser),
        "ipv6_hosting" => misc_bool!(ipv6_hosting),
        "api_warnings" => misc_bool!(api_warnings),
        "helpful_warnings" => misc_bool!(helpful_warnings),
        "check_new_rel" => misc_bool!(check_new_rel),
        "keep_awake" => misc_bool!(keep_awake),
        "nice" => {
            let Some(v) = value.trim().parse::<u8>().ok().filter(|v| *v <= 19) else {
                return bad_request("Expected nice 0..19");
            };
            c.nice = v;
            return misc_ok("nice", v);
        }
        "ionice" => {
            let v = value.trim().to_ascii_lowercase();
            if !nzbrush_core::config::valid_ionice(&v) {
                return bad_request("Invalid ionice");
            }
            c.ionice = v;
            return misc_ok("ionice", &c.ionice);
        }
        "disable_archive" => misc_bool!(disable_archive),
        "tray_icon" => misc_bool!(tray_icon),
        "publish_conflict" | "overwrite_files" => {
            use nzbrush_core::config::PublishConflict;
            if keyword == "overwrite_files" {
                let Some(overwrite) = crate::web_api::parse_bool_opt(Some(value)) else {
                    return bad_request("Invalid overwrite_files");
                };
                c.publish_conflict = if overwrite {
                    PublishConflict::Overwrite
                } else {
                    PublishConflict::Rename
                };
                return misc_ok("overwrite_files", overwrite);
            }
            c.publish_conflict = match value.trim().to_ascii_lowercase().as_str() {
                "rename" => PublishConflict::Rename,
                "skip" => PublishConflict::Skip,
                "overwrite" => PublishConflict::Overwrite,
                "fail" => PublishConflict::Fail,
                _ => return bad_request("Invalid publish_conflict"),
            };
            return misc_ok("publish_conflict", c.publish_conflict);
        }
        "folder_rename" => misc_bool!(folder_rename),
        "start_paused" => misc_bool!(start_paused),
        "rss_filenames" => misc_bool!(rss_filenames),
        "replace_underscores" => misc_bool!(replace_underscores),
        "enable_all_par" => misc_bool!(enable_all_par),
        "max_url_retries" => misc_num!(u8, max_url_retries),
        "size_limit" | "complete_free" => {
            let Some(bytes) = parse_byte_size_with_units(value, true) else {
                return bad_request(format!("Invalid {keyword}"));
            };
            if keyword == "size_limit" {
                c.size_limit = bytes;
            } else {
                c.complete_free = bytes;
            }
            return misc_ok(keyword, bytes);
        }
        "allow_incomplete_nzb" => misc_bool!(allow_incomplete_nzb),
        "adaptive_pipeline" => misc_bool!(adaptive_pipeline),
        "adaptive_connections" => misc_bool!(adaptive_connections),
        "tail_hedging" => misc_bool!(tail_hedging),
        "download_timeline" => misc_bool!(download_timeline),
        "web_session_lifetime" => {
            let Ok(lifetime) = serde_json::from_value(json!(value.trim())) else {
                return bad_request("Expected browser, 7, 15, 30 or forever");
            };
            c.web_session_lifetime = lifetime;
            return misc_ok(keyword, lifetime);
        }
        "storage_io_profile" => {
            let Some(profile) = nzbrush_core::config::StorageIoProfile::parse_str(value) else {
                return bad_request("Expected auto, hdd or ssd");
            };
            c.storage_io_profile = profile;
            return misc_ok(keyword, profile.as_str());
        }
        "article_retry_ms"
        | "article_read_kib"
        | "watch_stable_secs"
        | "max_concurrent_downloads"
        | "max_pipeline_depth"
        | "max_concurrent_unpack"
        | "tail_hedge_delay_ms" => {
            let Some((min, max)) = web_api::special_range(keyword) else {
                return bad_request("Unsupported setting");
            };
            let Some(n) = value
                .trim()
                .parse::<usize>()
                .ok()
                .filter(|v| (min..=max).contains(v))
            else {
                return bad_request(format!("{keyword}: {min}–{max}"));
            };
            match keyword {
                "max_pipeline_depth" => c.max_pipeline_depth = n,
                "max_concurrent_downloads" => c.max_concurrent_downloads = n,
                "max_concurrent_unpack" => c.max_concurrent_unpack = n,
                "watch_stable_secs" => c.watch_stable_secs = n as u64,
                "article_retry_ms" => c.article_retry_ms = n as u64,
                "article_read_kib" => c.article_read_kib = n as u64,
                _ => c.tail_hedge_delay_ms = n as u64,
            }
            return misc_ok(keyword, n);
        }
        "direct_unpack" => misc_bool!(direct_unpack),
        "direct_write" => misc_bool!(direct_write),
        "hard_linking" => misc_bool!(hard_linking),
        "hard_linking_ignore_ext" => misc_csv!(hard_linking_ignore_ext),
        "deobfuscate_final_filenames" => misc_bool!(deobfuscate_final_filenames),
        "top_only" => misc_bool!(top_only),
        "sfv_check" => misc_bool!(sfv_check),
        "flat_unpack" => misc_bool!(flat_unpack),
        "enable_recursive" | "recursive_unpack" => {
            misc_bool!(recursive_unpack, "enable_recursive")
        }
        "keep_broken_archives" => misc_bool!(keep_broken_archives),
        "fail_hopeless_jobs" => misc_bool!(fail_hopeless_jobs),
        "pre_check" => misc_bool!(pre_check),
        "script_can_fail" => misc_bool!(script_can_fail),
        "replace_spaces" => misc_bool!(replace_spaces),
        "replace_dots" => misc_bool!(replace_dots),
        "quota_resume" => misc_bool!(quota_resume),
        "config_lock" => misc_bool!(config_lock),
        "search_enabled" => misc_bool!(search_enabled),
        "new_nzb_on_failure" => misc_bool!(new_nzb_on_failure),
        "par2_quick_verify" | "par2_streaming_verify" => misc_bool!(par2_streaming_verify),
        "par2_full_md5_verify" => misc_bool!(par2_full_md5_verify),
        "par2_inplace" => misc_bool!(par2_inplace),
        "only_process_verified" => misc_bool!(only_process_verified),
        "replace_illegal" => misc_bool!(replace_illegal),
        "disconnect_on_empty_queue" => misc_bool!(disconnect_on_empty_queue),
        "auto_backup_enabled" => {
            let Some(b) = web_api::parse_bool_opt(Some(value)) else {
                return bad_request("Invalid boolean value");
            };
            c.auto_backup.enabled = b;
            return misc_ok("auto_backup_enabled", b);
        }
        "auto_backup_include_config" => {
            let Some(b) = web_api::parse_bool_opt(Some(value)) else {
                return bad_request("Invalid boolean value");
            };
            c.auto_backup.include_config = b;
            return misc_ok("auto_backup_include_config", b);
        }
        "auto_backup_include_state_db" => {
            let Some(b) = web_api::parse_bool_opt(Some(value)) else {
                return bad_request("Invalid boolean value");
            };
            c.auto_backup.include_state_db = b;
            return misc_ok("auto_backup_include_state_db", b);
        }
        "auto_backup_interval" => {
            let Some(interval) = nzbrush_core::config::AutoBackupInterval::parse(value) else {
                return bad_request("Invalid auto_backup_interval; expected 'daily' or 'weekly'");
            };
            c.auto_backup.interval = interval;
            return misc_ok("auto_backup_interval", interval);
        }
        "auto_backup_retention" => {
            let Ok(count) = value.trim().parse::<usize>() else {
                return bad_request(
                    "Invalid auto_backup_retention; expected integer between 1 and 365",
                );
            };
            if !(nzbrush_core::config::MIN_AUTO_BACKUP_RETENTION
                ..=nzbrush_core::config::MAX_AUTO_BACKUP_RETENTION)
                .contains(&count)
            {
                return bad_request(
                    "Invalid auto_backup_retention; expected integer between 1 and 365",
                );
            }
            c.auto_backup.retention_count = count;
            return misc_ok("auto_backup_retention", count);
        }

        // --- Numeric & clamped settings ---
        "max_art_tries" => misc_num!(u32, max_art_tries, |n: u32| n.max(1)),
        "propagation_delay" | "propagation_delay_mins" => {
            misc_num!(u64, propagation_delay_mins, "propagation_delay", |n: u64| n)
        }
        "rss_rate" | "rss_rate_mins" => {
            if let Ok(raw) = value.trim().parse::<u64>() {
                let clamped = raw.max(1);
                c.rss_rate_mins = clamped;
                let (status, mut body) = misc_ok("rss_rate", clamped);
                if clamped < nzbrush_core::MIN_RECOMMENDED_RSS_RATE_MINS {
                    body["warning"] = json!(format!(
                        "RSS check interval ({clamped} min) is below the recommended minimum of {} minutes; existing setting preserved.",
                        nzbrush_core::MIN_RECOMMENDED_RSS_RATE_MINS
                    ));
                }
                return (status, body);
            }
        }
        "ui_refresh_secs" => misc_num!(u64, ui_refresh_secs, |v: u64| v.min(3600)),
        "postproc_strategy" => {
            let Ok(strategy) = serde_json::from_value(json!(value.trim().to_ascii_lowercase()))
            else {
                return bad_request("Expected serial, balanced or parallel");
            };
            c.set_postproc_strategy(strategy);
            return misc_ok(keyword, strategy);
        }
        "sequential_postproc" => {
            use nzbrush_core::config::PostprocStrategy;
            let Some(serial) = web_api::parse_bool_opt(Some(value)) else {
                return bad_request("Invalid boolean value");
            };
            if serial {
                c.set_postproc_strategy(PostprocStrategy::Serial);
            } else if c.effective_postproc_strategy() == PostprocStrategy::Serial {
                c.set_postproc_strategy(PostprocStrategy::Balanced);
            }
            return misc_ok(keyword, serial);
        }
        "pause_on_repair" => misc_bool!(pause_on_repair),
        "pause_on_unpack" => misc_bool!(pause_on_unpack),
        "pause_on_script" => misc_bool!(pause_on_script),
        "postproc_success_scripts" => misc_csv!(postproc_success_scripts),
        "postproc_failure_scripts" => misc_csv!(postproc_failure_scripts),
        "par2_time_limit_secs" => misc_num!(u32, par2_time_limit_secs),
        "par2_threads" => misc_num!(usize, par2_threads),
        "par2_memory_mb" => misc_num!(usize, par2_memory_mb, |v: usize| v.max(16)),
        "ignore_samples" => misc_num!(u8, ignore_samples, |v: u8| v.min(2)),
        "watch_dir_scan_secs" => misc_num!(u64, watch_dir_scan_secs, |v: u64| v.max(1)),
        "script_timeout_secs" => misc_num!(u64, script_timeout_secs, |v: u64| v.max(1)),
        "articles_per_request" => misc_num!(usize, articles_per_request, |v: usize| v.clamp(1, 64)),
        "article_cache_limit_bytes" => {
            misc_num!(usize, article_cache_limit_bytes, |v: usize| v
                .max(1024 * 1024))
        }
        "max_inflight_articles" => {
            misc_num!(usize, max_inflight_articles, |v: usize| v.clamp(1, 4096))
        }
        "max_open_file_handles" => {
            misc_num!(usize, max_open_file_handles, |v: usize| v.clamp(4, 1024))
        }
        "schedule_poll_ms" => misc_num!(u64, schedule_poll_ms, |v: u64| v.max(50)),

        // --- Enum & integer-coded policy settings ---
        "inet_exposure" => misc_enum_u8!(inet_exposure, |v| match v {
            0 => InetExposure::LocalOnly,
            1 => InetExposure::AddNzb,
            2 => InetExposure::ApiOnly,
            3 => InetExposure::FullApi,
            4 => InetExposure::FullWebNoConfig,
            _ => InetExposure::FullWeb,
        }),
        "pause_on_pwrar" => misc_enum_u8!(pause_on_pwrar, |v| match v {
            1 => EncryptedArchivePolicy::Pause,
            2 => EncryptedArchivePolicy::Abort,
            _ => EncryptedArchivePolicy::Ignore,
        }),
        "unwanted_extensions_mode" => misc_enum_u8!(unwanted_extensions_mode, |v| match v {
            1 => UnwantedExtAction::Pause,
            2 => UnwantedExtAction::Fail,
            _ => UnwantedExtAction::Off,
        }),
        "no_dupes" | "no_series_dupes" | "no_smart_dupes" => {
            if let Ok(v) = value.trim().parse::<u8>() {
                let a = match v {
                    1 => DupAction::Ignore,
                    2 => DupAction::Pause,
                    3 => DupAction::Fail,
                    4 => DupAction::Tag,
                    _ => DupAction::Off,
                };
                match keyword {
                    "no_dupes" => c.no_dupes = a,
                    "no_series_dupes" => c.no_series_dupes = a,
                    _ => c.no_smart_dupes = a,
                }
                return misc_ok(keyword, a as u8);
            }
        }
        "default_pp" => {
            if let Some(pp) = value
                .trim()
                .parse::<i32>()
                .ok()
                .and_then(PostProcessLevel::from_i32)
            {
                c.default_pp = pp;
                return misc_ok("default_pp", pp.as_i32());
            }
        }
        "quota_period" => {
            let p = match value.trim().to_ascii_lowercase().as_str() {
                "day" => QuotaPeriod::Day,
                "week" => QuotaPeriod::Week,
                "manual" | "x" => QuotaPeriod::Manual,
                "month" => QuotaPeriod::Month,
                "none" | "" => QuotaPeriod::None,
                _ => return bad_request("Invalid quota_period value"),
            };
            c.quota_period = p;
            return misc_ok("quota_period", p);
        }
        "ui_theme" => {
            let id = value.trim().to_ascii_lowercase();
            if !crate::ui::is_known_ui_theme(&id) {
                return (
                    StatusCode::BAD_REQUEST,
                    json!({
                        "status": false,
                        "error": format!(
                            "unknown ui_theme '{}'; expected one of: {}",
                            value.trim(),
                            crate::ui::UI_THEME_IDS.join(", ")
                        ),
                    }),
                );
            }
            c.ui_theme = id.clone();
            return misc_ok("ui_theme", id);
        }
        "ui_color_scheme" => {
            let scheme = match value.trim().to_ascii_lowercase().as_str() {
                "dark" => "dark",
                "light" => "light",
                _ => "auto",
            };
            c.ui_color_scheme = scheme.into();
            return misc_ok("ui_color_scheme", scheme);
        }

        // --- Paths, scripts, strings & CSV lists ---
        "script_dir" => misc_opt_path!(script_dir),
        "dirscan_dir" | "watch_dir" => misc_opt_path!(watch_dir, "dirscan_dir"),
        "nzb_backup_dir" => misc_opt_path!(nzb_backup_dir),
        "password_file" => misc_opt_path!(password_file),
        "unrar_bin" => misc_opt_path!(unrar_bin),
        "sevenz_bin" => misc_opt_path!(sevenz_bin),
        "download_dir" => misc_req_path!(download_dir),
        "complete_dir" => misc_req_path!(complete_dir),
        "admin_dir" => misc_req_path!(admin_dir),
        "pre_script" => misc_opt_script!(pre_script),
        "end_queue_script" => misc_opt_script!(end_queue_script),
        "extension_options" => {
            let Ok((script, changes)) = serde_json::from_str::<(
                String,
                std::collections::BTreeMap<String, Option<String>>,
            )>(value) else {
                return bad_request("Invalid extension options");
            };
            if nzbrush_engine::scripts::extensions::update(c, &script, changes).is_none() {
                return bad_request("Unknown extension or invalid option");
            }
            return misc_ok("extension_options", true);
        }
        "script_env_prefixes" => misc_csv!(script_env_prefixes),
        "cleanup_list" => misc_csv!(cleanup_list),
        "unwanted_extensions" => misc_csv!(unwanted_extensions),
        "quick_check_ext_ignore" => {
            misc_csv!(quick_check_ext_ignore, |s: &str| {
                s.trim().trim_start_matches('.').to_ascii_lowercase()
            })
        }
        "allowed_root_dirs" => {
            let dirs: Vec<PathBuf> = value
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .collect();
            let resp = json!(dirs);
            c.allowed_root_dirs = dirs;
            return misc_ok("allowed_root_dirs", resp);
        }
        "url_base" => misc_str_default!(url_base, ""),
        "language" => misc_str_default!(language, "en"),
        "history_retention" => {
            let Some(policy) = nzbrush_core::config::HistoryRetention::parse(value) else {
                return bad_request("Expected all, archive, keep:N or days:N with positive N");
            };
            c.history_retention = policy.to_string();
            return misc_ok(keyword, &c.history_retention);
        }

        // --- Bandwidth, cache, quota & timers ---
        "bandwidth_max" | "bandwidth_max_bps" => {
            if value.trim().is_empty() {
                c.bandwidth_max_bps = 0;
                return (
                    StatusCode::OK,
                    json!({
                        "status": true,
                        "bandwidth_max": 0,
                        "config": { "misc": { "bandwidth_max": "" } },
                    }),
                );
            }
            if let Some(max_bps) = parse_byte_size_with_units(value, true) {
                c.bandwidth_max_bps = max_bps;
                return (
                    StatusCode::OK,
                    json!({
                        "status": true,
                        "bandwidth_max": max_bps,
                        "config": { "misc": { "bandwidth_max": format_bandwidth_max(max_bps) } },
                    }),
                );
            }
        }
        "cache_limit" => {
            if let Some(bytes) = parse_byte_size_with_units(value, true) {
                c.article_cache_limit_bytes = bytes as usize;
                return misc_ok("cache_limit", format_bandwidth_max(bytes));
            }
        }
        "quota_size" => {
            let bytes = if value.trim().is_empty() {
                0
            } else {
                match parse_byte_size_with_units(value, true) {
                    Some(b) => b,
                    None => return bad_request("Invalid quota_size value"),
                }
            };
            c.quota_size_bytes = bytes;
            return misc_ok("quota_size", format_bandwidth_max(bytes));
        }
        "min_free_space_bytes" | "download_free" => {
            let trimmed = value.trim();
            let bytes = if trimmed.is_empty() || trimmed == "0" {
                0
            } else if let Some(b) = parse_byte_size_with_units(trimmed, true) {
                b
            } else {
                return bad_request("Invalid min_free_space_bytes");
            };
            c.min_free_space_bytes = bytes;
            return misc_ok("min_free_space_bytes", bytes);
        }
        "rss_rate_secs" => {
            let v = value.trim();
            let parsed = if v.is_empty() || v == "0" {
                None
            } else {
                match v.parse::<u64>() {
                    Ok(seconds) => Some(seconds),
                    Err(_) => return bad_request("Invalid rss_rate_secs value"),
                }
            };
            c.rss_rate_secs = parsed;
            return misc_ok("rss_rate_secs", parsed);
        }

        "host" => {
            let h = value.trim().to_string();
            if h.is_empty() {
                return bad_request("Listen host cannot be empty");
            }
            c.host = h.clone();
            return misc_ok("host", h);
        }
        "port" => {
            if let Ok(p) = value.trim().parse::<u16>() {
                if p > 0 {
                    if c.https.mode != nzbrush_core::config::HttpsMode::Off && p == c.https.port {
                        return bad_request("HTTP and HTTPS require distinct ports");
                    }
                    c.port = p;
                    return misc_ok("port", p);
                }
            }
        }
        "xff_trusted_hosts" => {
            let hosts: Vec<String> = value
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            for host in &hosts {
                if let Err(err) = crate::auth::validate_xff_trusted_host_entry(host) {
                    return bad_request(err);
                }
            }
            c.xff_trusted_hosts = hosts.clone();
            return misc_ok("xff_trusted_hosts", hosts);
        }
        "api_logging" => {
            let Some(b) = web_api::parse_bool_opt(Some(value)) else {
                return bad_request("Invalid api_logging value");
            };
            c.logging.api_logging = b;
            return misc_ok(keyword, b);
        }
        _ => return bad_request(format!("Unknown config keyword '{keyword}'")),
    }

    bad_request("Invalid config value")
}

fn handle_set_config_logging(
    engine: &NzbEngine,
    section: &str,
    keyword: &str,
    value: &str,
) -> (StatusCode, Value) {
    let outcome: Result<Option<Value>, String> = match keyword {
        "log_level" => match parse_log_level_param(value) {
            Some(lvl) => {
                engine.update_config(|c| c.logging.log_level = lvl);
                Ok(Some(json!({ "log_level": lvl })))
            }
            None => Err(format!(
                "Invalid log_level '{value}' (expected 0..=3 or warn/info/debug/trace)"
            )),
        },
        "max_log_size" => match parse_byte_size_with_units(value, true) {
            Some(raw_bytes) => {
                let clamped = raw_bytes.clamp(
                    LoggingConfig::MIN_MAX_LOG_SIZE,
                    LoggingConfig::MAX_MAX_LOG_SIZE,
                );
                engine.update_config(|c| c.logging.max_log_size = clamped);
                Ok(Some(json!({ "max_log_size": clamped })))
            }
            None => Err(format!("Invalid max_log_size '{value}'")),
        },
        "log_backups" => match value.trim().parse::<usize>() {
            Ok(raw_backups) => {
                let clamped = raw_backups.min(LoggingConfig::MAX_LOG_BACKUPS);
                engine.update_config(|c| c.logging.log_backups = clamped);
                Ok(Some(json!({ "log_backups": clamped })))
            }
            Err(_) => Err(format!("Invalid log_backups '{value}'")),
        },
        "log_to_file" => {
            let b = parse_bool_param(Some(value), true);
            engine.update_config(|c| c.logging.log_to_file = b);
            Ok(Some(json!({ "log_to_file": b })))
        }
        "log_format" => match LogFormat::parse_str(value) {
            Some(fmt) => {
                engine.update_config(|c| c.logging.log_format = fmt);
                Ok(Some(json!({ "log_format": fmt.as_str() })))
            }
            None => Err(format!(
                "Invalid log_format '{value}' (expected 'text' or 'json')"
            )),
        },
        "log_dir" => {
            let trimmed = value.trim();
            let dir = (!trimmed.is_empty()).then(|| PathBuf::from(trimmed));
            engine.update_config(|c| c.logging.log_dir = dir);
            Ok(None)
        }
        "api_logging" => {
            let b = parse_bool_param(Some(value), false);
            engine.update_config(|c| c.logging.api_logging = b);
            Ok(Some(json!({ "api_logging": b })))
        }
        _ => Err(format!("Unknown logging config keyword '{keyword}'")),
    };

    match outcome {
        Ok(payload_opt) => {
            engine.apply_logging_config();
            let payload = payload_opt.unwrap_or_else(|| {
                let snap = engine.config_snapshot();
                json!({
                    "log_dir": snap.effective_log_dir().to_string_lossy(),
                    "logfile": snap.log_file_path().to_string_lossy(),
                })
            });
            tracing::info!(
                component = "config",
                section = %section,
                keyword = %keyword,
                "Updated logging configuration"
            );
            (
                StatusCode::OK,
                json!({ "status": true, "config": { section: payload } }),
            )
        }
        Err(msg) => bad_request(msg),
    }
}

pub(super) fn handle_del_config(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let section = params
        .get("section")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let keyword = params
        .get("keyword")
        .or_else(|| params.get("name"))
        .or_else(|| params.get("value"))
        .map(|s| s.trim())
        .unwrap_or("");
    match section.as_str() {
        "servers" => (
            StatusCode::OK,
            json!({ "status": engine.remove_server(keyword) }),
        ),
        "categories" => (
            StatusCode::OK,
            json!({ "status": engine.remove_category(keyword) }),
        ),
        _ => bad_request(format!("Unsupported del_config section '{section}'")),
    }
}

pub(super) fn list_scripts(cfg: &nzbrush_core::config::Config) -> Vec<String> {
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
    out.extend(
        nzbrush_engine::scripts::extensions::discover(cfg)
            .into_iter()
            .map(|e| e.script),
    );
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
#[test]
fn extension_options_api_controls_only_declared_settings() {
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = nzbrush_core::config::Config {
        script_dir: Some(tmp.path().into()),
        ..Default::default()
    };
    std::fs::write(
        tmp.path().join("example.sh"),
        "### NZBGET SCAN SCRIPT ###\n#Password=\n### NZBGET SCAN SCRIPT ###",
    )
    .unwrap();
    let (status, body) = apply_misc_setting(
        &mut cfg,
        "extension_options",
        r#"["example.sh",{"Password":"secret-input"}]"#,
    );
    assert!(status.is_success());
    assert!(!body.to_string().contains("secret-input"));
    assert_eq!(
        cfg.extension_options["example.sh"]["Password"],
        "secret-input"
    );
    assert!(!apply_misc_setting(
        &mut cfg,
        "extension_options",
        r#"["example.sh",{"PATH":"bad"}]"#
    )
    .0
    .is_success());
}
