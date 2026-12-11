mod entities;
mod read;

pub(super) use entities::{
    handle_del_category, handle_del_server, handle_set_category, handle_set_server,
};
pub(super) use read::handle_get_config;

use super::{
    format_bandwidth_max, parse_bool_param, parse_log_level_param, parse_speed_limit_spec,
};
use crate::{web_api, ApiState};
use axum::http::StatusCode;
use entities::{handle_set_config_category, handle_set_config_server};
use nzbrush_core::config::{
    mask_secret, redact_url_secrets, DupAction, EncryptedArchivePolicy, InetExposure, LogFormat,
    LoggingConfig, PostProcessLevel, QuotaPeriod, UnwantedExtAction, SECRET_MASK,
};
use nzbrush_engine::engine::NzbEngine;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use uuid::Uuid;

pub(super) fn handle_set_config(
    state: &ApiState,
    params: &HashMap<String, String>,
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
                return (
                    StatusCode::OK,
                    json!({
                        "status": true,
                        "config": { "misc": { "bandwidth_perc": pct } },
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
            if value.trim().is_empty() {
                engine.set_bandwidth_max(0);
                return (
                    StatusCode::OK,
                    json!({
                        "status": true,
                        "bandwidth_max": 0,
                        "config": { "misc": { "bandwidth_max": "" } },
                    }),
                );
            }
            if let Some((max_bps, _)) = parse_speed_limit_spec(value, 0, false) {
                engine.set_bandwidth_max(max_bps);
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
        "allow_incomplete_nzb" => {
            let b = parse_bool_param(Some(&value.to_string()), false);
            engine.update_config(|c| c.allow_incomplete_nzb = b);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "allow_incomplete_nzb": b } } }),
            );
        }
        "direct_unpack" => {
            let b = parse_bool_param(Some(&value.to_string()), false);
            engine.update_config(|c| c.direct_unpack = b);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "direct_unpack": b } } }),
            );
        }
        "direct_write" => {
            let b = parse_bool_param(Some(&value.to_string()), false);
            engine.update_config(|c| c.direct_write = b);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "direct_write": b } } }),
            );
        }
        "deobfuscate_final_filenames" => {
            let b = parse_bool_param(Some(&value.to_string()), false);
            engine.update_config(|c| c.deobfuscate_final_filenames = b);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "deobfuscate_final_filenames": b } } }),
            );
        }
        "top_only" => {
            let b = parse_bool_param(Some(&value.to_string()), false);
            engine.update_config(|c| c.top_only = b);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "top_only": b } } }),
            );
        }
        "cache_limit" => {
            if let Some((bytes, _)) = parse_speed_limit_spec(value, 0, false) {
                engine.update_config(|c| c.article_cache_limit_bytes = bytes as usize);
                return (
                    StatusCode::OK,
                    json!({ "status": true, "config": { "misc": { "cache_limit": format_bandwidth_max(bytes) } } }),
                );
            }
        }
        "script_dir" => {
            let v = value.trim();
            engine.update_config(|c| {
                c.script_dir = if v.is_empty() {
                    None
                } else {
                    Some(PathBuf::from(v))
                };
            });
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "script_dir": v } } }),
            );
        }
        "download_dir" => {
            let v = value.trim();
            if !v.is_empty() {
                engine.update_config(|c| c.download_dir = PathBuf::from(v));
                return (
                    StatusCode::OK,
                    json!({ "status": true, "config": { "misc": { "download_dir": v } } }),
                );
            }
        }
        "complete_dir" => {
            let v = value.trim();
            if !v.is_empty() {
                engine.update_config(|c| c.complete_dir = PathBuf::from(v));
                return (
                    StatusCode::OK,
                    json!({ "status": true, "config": { "misc": { "complete_dir": v } } }),
                );
            }
        }
        "admin_dir" => {
            let v = value.trim();
            if !v.is_empty() {
                engine.update_config(|c| c.admin_dir = PathBuf::from(v));
                return (
                    StatusCode::OK,
                    json!({ "status": true, "config": { "misc": { "admin_dir": v } } }),
                );
            }
        }
        "dirscan_dir" | "watch_dir" => {
            let v = value.trim();
            engine.update_config(|c| {
                c.watch_dir = if v.is_empty() {
                    None
                } else {
                    Some(PathBuf::from(v))
                };
            });
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "dirscan_dir": v } } }),
            );
        }
        "nzb_backup_dir" => {
            let v = value.trim();
            engine.update_config(|c| {
                c.nzb_backup_dir = if v.is_empty() {
                    None
                } else {
                    Some(PathBuf::from(v))
                };
            });
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "nzb_backup_dir": v } } }),
            );
        }
        "url_base" => {
            let v = value.trim().to_string();
            engine.update_config(|c| c.url_base = v.clone());
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "url_base": v } } }),
            );
        }
        "sfv_check" => {
            let b = parse_bool_param(Some(&value.to_string()), false);
            engine.update_config(|c| c.sfv_check = b);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "sfv_check": b } } }),
            );
        }
        "flat_unpack" => {
            let b = parse_bool_param(Some(&value.to_string()), false);
            engine.update_config(|c| c.flat_unpack = b);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "flat_unpack": b } } }),
            );
        }
        "enable_recursive" | "recursive_unpack" => {
            let b = parse_bool_param(Some(&value.to_string()), false);
            engine.update_config(|c| c.recursive_unpack = b);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "enable_recursive": b } } }),
            );
        }
        "keep_broken_archives" => {
            let b = parse_bool_param(Some(&value.to_string()), false);
            engine.update_config(|c| c.keep_broken_archives = b);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "keep_broken_archives": b } } }),
            );
        }
        "fail_hopeless_jobs" => {
            let b = parse_bool_param(Some(&value.to_string()), false);
            engine.update_config(|c| c.fail_hopeless_jobs = b);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "fail_hopeless_jobs": b } } }),
            );
        }
        "max_art_tries" => {
            if let Ok(n) = value.trim().parse::<u32>() {
                engine.update_config(|c| c.max_art_tries = n.max(1));
                return (
                    StatusCode::OK,
                    json!({ "status": true, "config": { "misc": { "max_art_tries": n.max(1) } } }),
                );
            }
        }
        "pre_check" => {
            let b = parse_bool_param(Some(&value.to_string()), false);
            engine.update_config(|c| c.pre_check = b);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "pre_check": b } } }),
            );
        }
        "propagation_delay" | "propagation_delay_mins" => {
            if let Ok(n) = value.trim().parse::<u64>() {
                engine.update_config(|c| c.propagation_delay_mins = n);
                return (
                    StatusCode::OK,
                    json!({ "status": true, "config": { "misc": { "propagation_delay": n } } }),
                );
            }
        }
        "rss_rate" | "rss_rate_mins" => {
            if let Ok(n) = value.trim().parse::<u64>() {
                engine.update_config(|c| c.rss_rate_mins = n.max(1));
                return (
                    StatusCode::OK,
                    json!({ "status": true, "config": { "misc": { "rss_rate": n.max(1) } } }),
                );
            }
        }
        "script_can_fail" => {
            let b = parse_bool_param(Some(&value.to_string()), false);
            engine.update_config(|c| c.script_can_fail = b);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "script_can_fail": b } } }),
            );
        }
        "replace_spaces" => {
            let b = parse_bool_param(Some(&value.to_string()), false);
            engine.update_config(|c| c.replace_spaces = b);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "replace_spaces": b } } }),
            );
        }
        "replace_dots" => {
            let b = parse_bool_param(Some(&value.to_string()), false);
            engine.update_config(|c| c.replace_dots = b);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "replace_dots": b } } }),
            );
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
            };
            let resolved = resolved.and_then(|opt| {
                if let Some(ref s) = opt {
                    web_api::validate_socks5_proxy_url(s)?;
                }
                Ok(opt)
            });
            match resolved {
                Ok(next) => {
                    engine.update_config(|c| c.proxy.socks5_url = next);
                }
                Err(msg) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        json!({ "status": false, "error": msg }),
                    );
                }
            }
            let effective = engine
                .config_snapshot()
                .proxy
                .socks5_url
                .as_deref()
                .map(redact_url_secrets)
                .unwrap_or_default();
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "socks5_proxy_url": effective } } }),
            );
        }
        "nscript_parameters" => {
            let v = value.to_string();
            engine.update_config(|c| c.nscript_parameters = v.clone());
            let sec_key = if section == "ncenter" {
                "ncenter"
            } else if section == "misc" {
                "misc"
            } else {
                "nscript"
            };
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { sec_key: { "nscript_parameters": v } } }),
            );
        }
        "quota_size" => {
            let bytes = if value.trim().is_empty() {
                0
            } else {
                match parse_speed_limit_spec(value, 0, false) {
                    Some((b, _)) => b,
                    None => {
                        return (
                            StatusCode::BAD_REQUEST,
                            json!({ "status": false, "error": "Invalid quota_size value" }),
                        );
                    }
                }
            };
            engine.update_config(|c| c.quota_size_bytes = bytes);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "quota_size": format_bandwidth_max(bytes) } } }),
            );
        }
        "quota_resume" => {
            let b = parse_bool_param(Some(&value.to_string()), false);
            engine.update_config(|c| c.quota_resume = b);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "quota_resume": b } } }),
            );
        }
        "script_env_prefixes" => {
            let prefixes: Vec<String> = value
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            engine.update_config(|c| c.script_env_prefixes = prefixes.clone());
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "script_env_prefixes": prefixes } } }),
            );
        }
        "host" => {
            let h = value.trim().to_string();
            if h.is_empty() {
                return (
                    StatusCode::BAD_REQUEST,
                    json!({ "status": false, "error": "Listen host cannot be empty" }),
                );
            }
            engine.update_config(|c| c.host = h.clone());
            return (
                StatusCode::OK,
                json!({ "status": true, "restart_required": true, "config": { "misc": { "host": h } } }),
            );
        }
        "port" => {
            if let Ok(p) = value.trim().parse::<u16>() {
                if p > 0 {
                    engine.update_config(|c| c.port = p);
                    return (
                        StatusCode::OK,
                        json!({ "status": true, "restart_required": true, "config": { "misc": { "port": p } } }),
                    );
                }
            }
        }
        "inet_exposure" => {
            if let Ok(v) = value.trim().parse::<u8>() {
                let lvl = match v {
                    0 => InetExposure::LocalOnly,
                    1 => InetExposure::AddNzb,
                    2 => InetExposure::ApiOnly,
                    3 => InetExposure::FullApi,
                    4 => InetExposure::FullWebNoConfig,
                    _ => InetExposure::FullWeb,
                };
                engine.update_config(|c| c.inet_exposure = lvl);
                return (
                    StatusCode::OK,
                    json!({ "status": true, "config": { "misc": { "inet_exposure": lvl as u8 } } }),
                );
            }
        }
        "config_lock" => {
            let b = parse_bool_param(Some(&value.to_string()), false);
            engine.update_config(|c| c.config_lock = b);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "config_lock": b } } }),
            );
        }
        "xff_trusted_hosts" => {
            let hosts: Vec<String> = value
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            for host in &hosts {
                if let Err(err) = crate::auth::validate_xff_trusted_host_entry(host) {
                    return (
                        StatusCode::BAD_REQUEST,
                        json!({ "status": false, "error": err }),
                    );
                }
            }
            engine.update_config(|c| c.xff_trusted_hosts = hosts.clone());
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "xff_trusted_hosts": hosts } } }),
            );
        }
        "web_username" => {
            let u = value.trim().to_string();
            let changed = engine.config_snapshot().web_username != u;
            engine.update_config(|c| c.web_username = u.clone());
            if changed {
                state.sessions.lock().clear();
            }
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "web_username": u } } }),
            );
        }
        "web_password" => {
            if value != SECRET_MASK {
                let pw = value.to_string();
                let changed = engine.config_snapshot().web_password != pw;
                engine.update_config(|c| c.web_password = pw);
                if changed {
                    state.sessions.lock().clear();
                }
            }
            let snap = engine.config_snapshot();
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "web_password": mask_secret(&snap.web_password), "has_web_login": !snap.web_username.trim().is_empty() && !snap.web_password.is_empty() } } }),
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
        "search_enabled" => {
            let b = parse_bool_param(Some(&value.to_string()), true);
            engine.update_config(|c| c.search_enabled = b);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "search_enabled": b } } }),
            );
        }
        "language" => {
            let lang = value.trim().to_string();
            engine.update_config(|c| {
                c.language = if lang.is_empty() {
                    "en".into()
                } else {
                    lang.clone()
                }
            });
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "language": engine.config_snapshot().language } } }),
            );
        }
        "ui_color_scheme" => {
            let scheme = match value.trim().to_ascii_lowercase().as_str() {
                "dark" => "dark",
                "light" => "light",
                _ => "auto",
            };
            engine.update_config(|c| c.ui_color_scheme = scheme.into());
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "ui_color_scheme": scheme } } }),
            );
        }
        "ui_refresh_secs" => {
            if let Ok(v) = value.trim().parse::<u64>() {
                engine.update_config(|c| c.ui_refresh_secs = v.min(3600));
                return (
                    StatusCode::OK,
                    json!({ "status": true, "config": { "misc": { "ui_refresh_secs": v.min(3600) } } }),
                );
            }
        }
        "history_retention" => {
            let v = value.trim().to_string();
            engine.update_config(|c| {
                c.history_retention = if v.is_empty() {
                    "all".into()
                } else {
                    v.clone()
                }
            });
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "history_retention": engine.config_snapshot().history_retention } } }),
            );
        }
        "default_pp" => {
            if let Some(pp) = value
                .trim()
                .parse::<i32>()
                .ok()
                .and_then(PostProcessLevel::from_i32)
            {
                engine.update_config(|c| c.default_pp = pp);
                return (
                    StatusCode::OK,
                    json!({ "status": true, "config": { "misc": { "default_pp": pp.as_i32() } } }),
                );
            }
        }
        "new_nzb_on_failure" => {
            let b = parse_bool_param(Some(&value.to_string()), false);
            engine.update_config(|c| c.new_nzb_on_failure = b);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "new_nzb_on_failure": b } } }),
            );
        }
        "par2_streaming_verify" => {
            let b = parse_bool_param(Some(&value.to_string()), true);
            engine.update_config(|c| c.par2_streaming_verify = b);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "par2_streaming_verify": b } } }),
            );
        }
        "par2_full_md5_verify" => {
            let b = parse_bool_param(Some(&value.to_string()), false);
            engine.update_config(|c| c.par2_full_md5_verify = b);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "par2_full_md5_verify": b } } }),
            );
        }
        "par2_inplace" => {
            let b = parse_bool_param(Some(&value.to_string()), true);
            engine.update_config(|c| c.par2_inplace = b);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "par2_inplace": b } } }),
            );
        }
        "par2_threads" => {
            if let Ok(v) = value.trim().parse::<usize>() {
                engine.update_config(|c| c.par2_threads = v);
                return (
                    StatusCode::OK,
                    json!({ "status": true, "config": { "misc": { "par2_threads": v } } }),
                );
            }
        }
        "par2_memory_mb" => {
            if let Ok(v) = value.trim().parse::<usize>() {
                engine.update_config(|c| c.par2_memory_mb = v.max(16));
                return (
                    StatusCode::OK,
                    json!({ "status": true, "config": { "misc": { "par2_memory_mb": v.max(16) } } }),
                );
            }
        }
        "quick_check_ext_ignore" => {
            let list: Vec<String> = value
                .split(',')
                .map(|s| s.trim().trim_start_matches('.').to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect();
            engine.update_config(|c| c.quick_check_ext_ignore = list.clone());
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "quick_check_ext_ignore": list } } }),
            );
        }
        "only_process_verified" => {
            let b = parse_bool_param(Some(&value.to_string()), false);
            engine.update_config(|c| c.only_process_verified = b);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "only_process_verified": b } } }),
            );
        }
        "pause_on_pwrar" => {
            if let Ok(v) = value.trim().parse::<u8>() {
                let pol = match v {
                    1 => EncryptedArchivePolicy::Pause,
                    2 => EncryptedArchivePolicy::Abort,
                    _ => EncryptedArchivePolicy::Ignore,
                };
                engine.update_config(|c| c.pause_on_pwrar = pol);
                return (
                    StatusCode::OK,
                    json!({ "status": true, "config": { "misc": { "pause_on_pwrar": pol as u8 } } }),
                );
            }
        }
        "replace_illegal" => {
            let b = parse_bool_param(Some(&value.to_string()), true);
            engine.update_config(|c| c.replace_illegal = b);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "replace_illegal": b } } }),
            );
        }
        "cleanup_list" => {
            let list: Vec<String> = value
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            engine.update_config(|c| c.cleanup_list = list.clone());
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "cleanup_list": list } } }),
            );
        }
        "unwanted_extensions" => {
            let list: Vec<String> = value
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            engine.update_config(|c| c.unwanted_extensions = list.clone());
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "unwanted_extensions": list } } }),
            );
        }
        "unwanted_extensions_mode" => {
            if let Ok(v) = value.trim().parse::<u8>() {
                let m = match v {
                    1 => UnwantedExtAction::Pause,
                    2 => UnwantedExtAction::Fail,
                    _ => UnwantedExtAction::Off,
                };
                engine.update_config(|c| c.unwanted_extensions_mode = m);
                return (
                    StatusCode::OK,
                    json!({ "status": true, "config": { "misc": { "unwanted_extensions_mode": m as u8 } } }),
                );
            }
        }
        "ignore_samples" => {
            if let Ok(v) = value.trim().parse::<u8>() {
                engine.update_config(|c| c.ignore_samples = v.min(2));
                return (
                    StatusCode::OK,
                    json!({ "status": true, "config": { "misc": { "ignore_samples": v.min(2) } } }),
                );
            }
        }
        "no_dupes" | "no_series_dupes" | "no_smart_dupes" => {
            if let Ok(v) = value.trim().parse::<u8>() {
                let a = match v {
                    1 => DupAction::Ignore,
                    2 => DupAction::Pause,
                    3 => DupAction::Fail,
                    4 => DupAction::Tag,
                    _ => DupAction::Off,
                };
                engine.update_config(|c| match keyword.as_str() {
                    "no_dupes" => c.no_dupes = a,
                    "no_series_dupes" => c.no_series_dupes = a,
                    _ => c.no_smart_dupes = a,
                });
                return (
                    StatusCode::OK,
                    json!({ "status": true, "config": { "misc": { keyword: a as u8 } } }),
                );
            }
        }
        "quota_period" => {
            let p = match value.trim().to_ascii_lowercase().as_str() {
                "day" => QuotaPeriod::Day,
                "week" => QuotaPeriod::Week,
                "month" => QuotaPeriod::Month,
                _ => QuotaPeriod::None,
            };
            engine.update_config(|c| c.quota_period = p);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "quota_period": p } } }),
            );
        }
        "disconnect_on_empty_queue" => {
            let b = parse_bool_param(Some(&value.to_string()), true);
            engine.update_config(|c| c.disconnect_on_empty_queue = b);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "disconnect_on_empty_queue": b } } }),
            );
        }
        "watch_dir_scan_secs" => {
            if let Ok(v) = value.trim().parse::<u64>() {
                engine.update_config(|c| c.watch_dir_scan_secs = v.max(1));
                return (
                    StatusCode::OK,
                    json!({ "status": true, "config": { "misc": { "watch_dir_scan_secs": v.max(1) } } }),
                );
            }
        }
        "min_free_space_bytes" => {
            let bytes = if value.trim().is_empty() || value.trim() == "0" {
                0
            } else if let Ok(raw) = value.trim().parse::<u64>() {
                raw
            } else if let Some((b, _)) = parse_speed_limit_spec(value, 0, false) {
                b
            } else {
                return (
                    StatusCode::BAD_REQUEST,
                    json!({ "status": false, "error": "Invalid min_free_space_bytes" }),
                );
            };
            engine.update_config(|c| c.min_free_space_bytes = bytes);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "min_free_space_bytes": bytes } } }),
            );
        }
        "password_file" => {
            let p = value.trim();
            engine.update_config(|c| {
                c.password_file = if p.is_empty() {
                    None
                } else {
                    Some(PathBuf::from(p))
                }
            });
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "password_file": p } } }),
            );
        }
        "allowed_root_dirs" => {
            let dirs: Vec<PathBuf> = value
                .split(',')
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .collect();
            engine.update_config(|c| c.allowed_root_dirs = dirs.clone());
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "allowed_root_dirs": dirs } } }),
            );
        }
        "pre_script" => {
            let v = value.trim();
            let opt = if v.is_empty() || v.eq_ignore_ascii_case("none") {
                None
            } else {
                Some(v.to_string())
            };
            engine.update_config(|c| c.pre_script = opt.clone());
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "pre_script": opt.as_deref().unwrap_or("None") } } }),
            );
        }
        "end_queue_script" => {
            let v = value.trim();
            let opt = if v.is_empty() || v.eq_ignore_ascii_case("none") {
                None
            } else {
                Some(v.to_string())
            };
            engine.update_config(|c| c.end_queue_script = opt.clone());
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "end_queue_script": opt.as_deref().unwrap_or("None") } } }),
            );
        }
        "script_timeout_secs" => {
            if let Ok(v) = value.trim().parse::<u64>() {
                engine.update_config(|c| c.script_timeout_secs = v.max(1));
                return (
                    StatusCode::OK,
                    json!({ "status": true, "config": { "misc": { "script_timeout_secs": v.max(1) } } }),
                );
            }
        }
        "articles_per_request" => {
            if let Ok(v) = value.trim().parse::<usize>() {
                engine.update_config(|c| c.articles_per_request = v.clamp(1, 64));
                return (
                    StatusCode::OK,
                    json!({ "status": true, "config": { "misc": { "articles_per_request": v.clamp(1, 64) } } }),
                );
            }
        }
        "article_cache_limit_bytes" => {
            if let Ok(v) = value.trim().parse::<usize>() {
                engine.update_config(|c| c.article_cache_limit_bytes = v.max(1024 * 1024));
                return (
                    StatusCode::OK,
                    json!({ "status": true, "config": { "misc": { "article_cache_limit_bytes": v.max(1024 * 1024) } } }),
                );
            }
        }
        "max_inflight_articles" => {
            if let Ok(v) = value.trim().parse::<usize>() {
                engine.update_config(|c| c.max_inflight_articles = v.clamp(1, 4096));
                return (
                    StatusCode::OK,
                    json!({ "status": true, "restart_required": true, "config": { "misc": { "max_inflight_articles": v.clamp(1, 4096) } } }),
                );
            }
        }
        "max_open_file_handles" => {
            if let Ok(v) = value.trim().parse::<usize>() {
                engine.update_config(|c| c.max_open_file_handles = v.clamp(4, 1024));
                return (
                    StatusCode::OK,
                    json!({ "status": true, "restart_required": true, "config": { "misc": { "max_open_file_handles": v.clamp(4, 1024) } } }),
                );
            }
        }
        "rss_rate_secs" => {
            let v = value.trim();
            let parsed = if v.is_empty() || v == "0" {
                None
            } else {
                v.parse::<u64>().ok()
            };
            engine.update_config(|c| c.rss_rate_secs = parsed);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "rss_rate_secs": parsed } } }),
            );
        }
        "schedule_poll_ms" => {
            if let Ok(v) = value.trim().parse::<u64>() {
                engine.update_config(|c| c.schedule_poll_ms = v.max(50));
                return (
                    StatusCode::OK,
                    json!({ "status": true, "config": { "misc": { "schedule_poll_ms": v.max(50) } } }),
                );
            }
        }
        "unrar_bin" | "sevenz_bin" | "par2_bin" => {
            let v = value.trim();
            let opt = if v.is_empty() {
                None
            } else {
                Some(PathBuf::from(v))
            };
            engine.update_config(|c| match keyword.as_str() {
                "unrar_bin" => c.unrar_bin = opt.clone(),
                "sevenz_bin" => c.sevenz_bin = opt.clone(),
                _ => c.par2_bin = opt.clone(),
            });
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { keyword: v } } }),
            );
        }
        "api_logging" => {
            let b = parse_bool_param(Some(&value.to_string()), false);
            engine.update_config(|c| c.logging.api_logging = b);
            engine.apply_logging_config();
            tracing::info!(
                component = "config",
                section = "misc",
                keyword = %keyword,
                "Updated logging configuration"
            );
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "api_logging": b } } }),
            );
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

fn parse_log_size_bytes(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.is_empty() || s.starts_with('-') || s.ends_with('%') {
        return None;
    }
    if let Ok(bytes) = s.parse::<u64>() {
        return Some(bytes);
    }
    let up = s.to_ascii_uppercase();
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
            if !v.is_finite() || v < 0.0 {
                return None;
            }
            let scaled = (v * mult as f64).round();
            if scaled >= u64::MAX as f64 {
                return Some(u64::MAX);
            }
            return Some(scaled as u64);
        }
    }
    if let Some(num) = up.strip_suffix('B') {
        return num.trim().parse::<u64>().ok();
    }
    None
}

fn handle_set_config_logging(
    engine: &NzbEngine,
    section: &str,
    keyword: &str,
    value: &str,
) -> (StatusCode, Value) {
    match keyword {
        "log_level" => {
            let Some(lvl) = parse_log_level_param(value) else {
                return (
                    StatusCode::BAD_REQUEST,
                    json!({
                        "status": false,
                        "error": format!(
                            "Invalid log_level '{value}' (expected 0..=3 or warn/info/debug/trace)"
                        ),
                    }),
                );
            };
            engine.update_config(|c| c.logging.log_level = lvl);
            engine.apply_logging_config();
            tracing::info!(
                component = "config",
                section = %section,
                keyword = %keyword,
                "Updated logging configuration"
            );
            (
                StatusCode::OK,
                json!({ "status": true, "config": { "logging": { "log_level": lvl } } }),
            )
        }
        "max_log_size" => {
            let Some(raw_bytes) = parse_log_size_bytes(value) else {
                return (
                    StatusCode::BAD_REQUEST,
                    json!({
                        "status": false,
                        "error": format!("Invalid max_log_size '{value}'"),
                    }),
                );
            };
            let clamped = raw_bytes.clamp(
                LoggingConfig::MIN_MAX_LOG_SIZE,
                LoggingConfig::MAX_MAX_LOG_SIZE,
            );
            engine.update_config(|c| c.logging.max_log_size = clamped);
            engine.apply_logging_config();
            tracing::info!(
                component = "config",
                section = %section,
                keyword = %keyword,
                "Updated logging configuration"
            );
            (
                StatusCode::OK,
                json!({ "status": true, "config": { "logging": { "max_log_size": clamped } } }),
            )
        }
        "log_backups" => {
            let Ok(raw_backups) = value.trim().parse::<usize>() else {
                return (
                    StatusCode::BAD_REQUEST,
                    json!({
                        "status": false,
                        "error": format!("Invalid log_backups '{value}'"),
                    }),
                );
            };
            let clamped = raw_backups.min(LoggingConfig::MAX_LOG_BACKUPS);
            engine.update_config(|c| c.logging.log_backups = clamped);
            engine.apply_logging_config();
            tracing::info!(
                component = "config",
                section = %section,
                keyword = %keyword,
                "Updated logging configuration"
            );
            (
                StatusCode::OK,
                json!({ "status": true, "config": { "logging": { "log_backups": clamped } } }),
            )
        }
        "log_to_file" => {
            let b = parse_bool_param(Some(&value.to_string()), true);
            engine.update_config(|c| c.logging.log_to_file = b);
            engine.apply_logging_config();
            tracing::info!(
                component = "config",
                section = %section,
                keyword = %keyword,
                "Updated logging configuration"
            );
            (
                StatusCode::OK,
                json!({ "status": true, "config": { "logging": { "log_to_file": b } } }),
            )
        }
        "log_format" => {
            let Some(fmt) = LogFormat::parse_str(value) else {
                return (
                    StatusCode::BAD_REQUEST,
                    json!({
                        "status": false,
                        "error": format!("Invalid log_format '{value}' (expected 'text' or 'json')"),
                    }),
                );
            };
            engine.update_config(|c| c.logging.log_format = fmt);
            engine.apply_logging_config();
            tracing::info!(
                component = "config",
                section = %section,
                keyword = %keyword,
                "Updated logging configuration"
            );
            (
                StatusCode::OK,
                json!({ "status": true, "config": { "logging": { "log_format": fmt.as_str() } } }),
            )
        }
        "log_dir" => {
            let trimmed = value.trim();
            engine.update_config(|c| {
                c.logging.log_dir = if trimmed.is_empty() {
                    None
                } else {
                    Some(PathBuf::from(trimmed))
                };
            });
            engine.apply_logging_config();
            let snap = engine.config_snapshot();
            let effective_dir = snap.effective_log_dir().to_string_lossy().into_owned();
            let logfile = snap.log_file_path().to_string_lossy().into_owned();
            tracing::info!(
                component = "config",
                section = %section,
                keyword = %keyword,
                "Updated logging configuration"
            );
            (
                StatusCode::OK,
                json!({
                    "status": true,
                    "config": {
                        "logging": {
                            "log_dir": effective_dir,
                            "logfile": logfile,
                        }
                    }
                }),
            )
        }
        "api_logging" => {
            let b = parse_bool_param(Some(&value.to_string()), false);
            engine.update_config(|c| c.logging.api_logging = b);
            engine.apply_logging_config();
            tracing::info!(
                component = "config",
                section = %section,
                keyword = %keyword,
                "Updated logging configuration"
            );
            (
                StatusCode::OK,
                json!({ "status": true, "config": { "logging": { "api_logging": b } } }),
            )
        }
        _ => (
            StatusCode::BAD_REQUEST,
            json!({
                "status": false,
                "error": format!("Unknown logging config keyword '{keyword}'"),
            }),
        ),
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
        _ => (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": format!("Unsupported del_config section '{section}'") }),
        ),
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
    out.sort();
    out
}
