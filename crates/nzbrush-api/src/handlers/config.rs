use super::{
    format_bandwidth_max, parse_bool_param, parse_log_level_param, parse_speed_limit_spec,
};
use crate::{web_api, ApiState};
use axum::http::StatusCode;
use nzbrush_core::config::{
    mask_secret, redact_url_secrets, CategoryConfig, Config, DupAction, EncryptedArchivePolicy,
    IndexerConfig, InetExposure, IpVersion, LogFormat, LoggingConfig, NotificationChannel,
    NotificationChannelKind, PostProcessLevel, Priority, QuotaPeriod, ServerConfig, TlsVerifyLevel,
    UnwantedExtAction, SECRET_MASK,
};
use nzbrush_engine::engine::NzbEngine;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use uuid::Uuid;

fn server_to_config_json(s: &ServerConfig, cfg: &Config) -> Value {
    json!({
        "name": s.name,
        "displayname": if s.display_name.is_empty() { s.name.clone() } else { s.display_name.clone() },
        "host": s.host,
        "port": s.port,
        "timeout": s.timeout_secs,
        "username": s.username,
        "password": mask_secret(&s.password),
        "has_password": !s.password.is_empty(),
        "connections": s.connections,
        "ssl": if s.ssl { 1 } else { 0 },
        "ssl_verify": match s.ssl_verify {
            TlsVerifyLevel::Disabled => 0,
            TlsVerifyLevel::Minimal => 1,
            TlsVerifyLevel::Medium => 2,
            TlsVerifyLevel::Strict => 3,
        },
        "ssl_ciphers": s.ssl_ciphers,
        "ip_version": match s.ip_version {
            IpVersion::Auto => "auto",
            IpVersion::V4Only => "v4_only",
            IpVersion::V6Only => "v6_only",
        },
        "enable": if s.enabled { 1 } else { 0 },
        "enabled": s.enabled,
        "required": if s.required { 1 } else { 0 },
        "optional": if s.optional { 1 } else { 0 },
        "pipelining_requests": s.articles_per_request.unwrap_or(cfg.articles_per_request),
        "articles_per_request": s.articles_per_request,
        "send_group": if s.send_group { 1 } else { 0 },
        "retention": s.retention_days,
        "retention_days": s.retention_days,
        "expire_date": s.expire_date.as_deref().unwrap_or(""),
        "quota": if s.quota_bytes == 0 { String::new() } else { format_bandwidth_max(s.quota_bytes) },
        "quota_bytes": s.quota_bytes,
        "usage_at_start": 0,
        "priority": s.priority,
        "notes": s.notes,
    })
}

fn category_to_config_json(c: &CategoryConfig) -> Value {
    json!({
        "name": c.name,
        "order": c.order,
        "pp": c.pp.map(|p| p.as_i32()),
        "script": c.script,
        "dir": c.dir,
        "priority": c.priority.map(|p| p.as_i32()),
        "groups": c.groups,
    })
}

fn build_misc_config_map(cfg: &Config) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert(
        "download_dir".into(),
        json!(cfg.download_dir.to_string_lossy()),
    );
    m.insert(
        "complete_dir".into(),
        json!(cfg.complete_dir.to_string_lossy()),
    );
    m.insert("admin_dir".into(), json!(cfg.admin_dir.to_string_lossy()));
    m.insert(
        "script_dir".into(),
        json!(cfg
            .script_dir
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default()),
    );
    m.insert(
        "dirscan_dir".into(),
        json!(cfg
            .watch_dir
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default()),
    );
    m.insert(
        "nzb_backup_dir".into(),
        json!(cfg
            .nzb_backup_dir
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default()),
    );
    m.insert("host".into(), json!(cfg.host));
    m.insert("port".into(), json!(cfg.port));
    m.insert("url_base".into(), json!(cfg.url_base));
    m.insert(
        "allow_incomplete_nzb".into(),
        json!(cfg.allow_incomplete_nzb),
    );
    m.insert("direct_write".into(), json!(cfg.direct_write));
    m.insert("direct_unpack".into(), json!(cfg.direct_unpack));
    m.insert(
        "deobfuscate_final_filenames".into(),
        json!(cfg.deobfuscate_final_filenames),
    );
    m.insert("bandwidth_limit_bps".into(), json!(cfg.bandwidth_limit_bps));
    m.insert(
        "bandwidth_max".into(),
        json!(format_bandwidth_max(cfg.bandwidth_max_bps)),
    );
    m.insert(
        "bandwidth_perc".into(),
        json!(cfg.speedlimit_percent.unwrap_or(100)),
    );
    m.insert(
        "cache_limit".into(),
        json!(format_bandwidth_max(cfg.article_cache_limit_bytes as u64)),
    );
    m.insert("config_lock".into(), json!(cfg.config_lock));
    m.insert("top_only".into(), json!(cfg.top_only));
    m.insert("sfv_check".into(), json!(cfg.sfv_check));
    m.insert("flat_unpack".into(), json!(cfg.flat_unpack));
    m.insert("enable_recursive".into(), json!(cfg.recursive_unpack));
    m.insert(
        "keep_broken_archives".into(),
        json!(cfg.keep_broken_archives),
    );
    m.insert("fail_hopeless_jobs".into(), json!(cfg.fail_hopeless_jobs));
    m.insert("max_art_tries".into(), json!(cfg.max_art_tries));
    m.insert("pre_check".into(), json!(cfg.pre_check));
    m.insert(
        "propagation_delay".into(),
        json!(cfg.propagation_delay_mins),
    );
    m.insert("rss_rate".into(), json!(cfg.rss_rate_mins));
    m.insert("script_can_fail".into(), json!(cfg.script_can_fail));
    m.insert("replace_spaces".into(), json!(cfg.replace_spaces));
    m.insert("replace_dots".into(), json!(cfg.replace_dots));
    m.insert(
        "quota_size".into(),
        json!(if cfg.quota_size_bytes == 0 {
            String::new()
        } else {
            format_bandwidth_max(cfg.quota_size_bytes)
        }),
    );
    m.insert("quota_resume".into(), json!(cfg.quota_resume));
    m.insert(
        "socks5_proxy_url".into(),
        json!(cfg
            .proxy
            .socks5_url
            .as_deref()
            .map(redact_url_secrets)
            .unwrap_or_default()),
    );
    m.insert(
        "http_proxy".into(),
        json!(cfg
            .proxy
            .http_proxy
            .as_deref()
            .map(redact_url_secrets)
            .unwrap_or_default()),
    );
    m.insert(
        "https_proxy".into(),
        json!(cfg
            .proxy
            .https_proxy
            .as_deref()
            .map(redact_url_secrets)
            .unwrap_or_default()),
    );
    m.insert(
        "pre_script".into(),
        json!(cfg.pre_script.as_deref().unwrap_or("None")),
    );
    m.insert(
        "end_queue_script".into(),
        json!(cfg.end_queue_script.as_deref().unwrap_or("None")),
    );
    m.insert("script_env_prefixes".into(), json!(cfg.script_env_prefixes));
    m.insert("inet_exposure".into(), json!(cfg.inet_exposure as u8));
    m.insert("xff_trusted_hosts".into(), json!(cfg.xff_trusted_hosts));
    m.insert("api_key".into(), json!(mask_secret(&cfg.api_key)));
    m.insert("nzb_key".into(), json!(mask_secret(&cfg.nzb_key)));
    m.insert("web_username".into(), json!(cfg.web_username));
    m.insert("web_password".into(), json!(mask_secret(&cfg.web_password)));
    m.insert(
        "has_web_login".into(),
        json!(!cfg.web_username.trim().is_empty() && !cfg.web_password.is_empty()),
    );
    m.insert("search_enabled".into(), json!(cfg.search_enabled));
    m.insert("language".into(), json!(cfg.language));
    m.insert("ui_color_scheme".into(), json!(cfg.ui_color_scheme));
    m.insert("ui_refresh_secs".into(), json!(cfg.ui_refresh_secs));
    m.insert("history_retention".into(), json!(cfg.history_retention));
    m.insert("default_pp".into(), json!(cfg.default_pp.as_i32()));
    m.insert("new_nzb_on_failure".into(), json!(cfg.new_nzb_on_failure));
    m.insert(
        "par2_streaming_verify".into(),
        json!(cfg.par2_streaming_verify),
    );
    m.insert(
        "par2_full_md5_verify".into(),
        json!(cfg.par2_full_md5_verify),
    );
    m.insert("par2_inplace".into(), json!(cfg.par2_inplace));
    m.insert("par2_threads".into(), json!(cfg.par2_threads));
    m.insert("par2_memory_mb".into(), json!(cfg.par2_memory_mb));
    m.insert(
        "quick_check_ext_ignore".into(),
        json!(cfg.quick_check_ext_ignore),
    );
    m.insert(
        "only_process_verified".into(),
        json!(cfg.only_process_verified),
    );
    m.insert("pause_on_pwrar".into(), json!(cfg.pause_on_pwrar as u8));
    m.insert("replace_illegal".into(), json!(cfg.replace_illegal));
    m.insert("cleanup_list".into(), json!(cfg.cleanup_list));
    m.insert("unwanted_extensions".into(), json!(cfg.unwanted_extensions));
    m.insert(
        "unwanted_extensions_mode".into(),
        json!(cfg.unwanted_extensions_mode as u8),
    );
    m.insert("ignore_samples".into(), json!(cfg.ignore_samples));
    m.insert("no_dupes".into(), json!(cfg.no_dupes as u8));
    m.insert("no_series_dupes".into(), json!(cfg.no_series_dupes as u8));
    m.insert("no_smart_dupes".into(), json!(cfg.no_smart_dupes as u8));
    m.insert("quota_period".into(), json!(cfg.quota_period));
    m.insert(
        "disconnect_on_empty_queue".into(),
        json!(cfg.disconnect_on_empty_queue),
    );
    m.insert("watch_dir_scan_secs".into(), json!(cfg.watch_dir_scan_secs));
    m.insert(
        "min_free_space_bytes".into(),
        json!(cfg.min_free_space_bytes),
    );
    m.insert(
        "password_file".into(),
        json!(cfg
            .password_file
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default()),
    );
    m.insert(
        "allowed_root_dirs".into(),
        json!(cfg
            .allowed_root_dirs
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect::<Vec<_>>()),
    );
    m.insert("script_timeout_secs".into(), json!(cfg.script_timeout_secs));
    m.insert("nscript_parameters".into(), json!(cfg.nscript_parameters));
    m.insert("api_logging".into(), json!(cfg.logging.api_logging));
    m
}

fn build_rss_config(cfg: &Config) -> Vec<Value> {
    cfg.rss_feeds
        .iter()
        .map(|f| {
            let safe_uris: Vec<String> = f
                .effective_uris()
                .into_iter()
                .map(|u| redact_url_secrets(&u))
                .collect();
            json!({
                "name": f.name,
                "uri": safe_uris,
                "cat": f.category.as_deref().unwrap_or(""),
                "pp": f.pp.map(|p| p.as_i32().to_string()).unwrap_or_default(),
                "script": f.script.as_deref().unwrap_or(""),
                "enable": if f.enabled { 1 } else { 0 },
                "enabled": f.enabled,
                "is_cart": f.is_cart,
                "priority": f.priority.map(|p| p.as_i32()).unwrap_or(-100),
                "fetch_duplicates": if f.allow_duplicates { 1 } else { 0 },
                "allow_duplicates": f.allow_duplicates,
                "filters": f.filters,
            })
        })
        .collect()
}

fn is_sensitive_header_name(key: &str) -> bool {
    let kl = key.to_ascii_lowercase();
    kl.contains("auth")
        || kl.contains("token")
        || kl.contains("key")
        || kl.contains("secret")
        || kl.contains("pass")
        || kl.contains("cookie")
        || kl.contains("bearer")
        || kl.contains("sign")
}

/// Explicit allowlist serializer for `NotificationChannel` so credentials, tokens,
/// sensitive webhook headers, PEM material, and Apprise URLs are never exposed.
fn notification_channel_to_config_json(ch: &NotificationChannel) -> Value {
    let kind = match &ch.kind {
        NotificationChannelKind::Smtp {
            host,
            port,
            username,
            password,
            from,
            to,
            template,
            tls_mode,
            custom_ca_pem,
        } => json!({
            "type": "smtp",
            "host": host,
            "port": port,
            "username": username,
            "password": mask_secret(password),
            "from": from,
            "to": to,
            "template": template,
            "tls_mode": tls_mode,
            "custom_ca_pem": custom_ca_pem.as_deref().map(mask_secret),
        }),
        NotificationChannelKind::Webhook { url, headers } => {
            let masked_headers: Map<String, Value> = headers
                .iter()
                .map(|(k, v)| {
                    let safe_val = if is_sensitive_header_name(k) {
                        SECRET_MASK.to_string()
                    } else {
                        v.clone()
                    };
                    (k.clone(), Value::String(safe_val))
                })
                .collect();
            json!({
                "type": "webhook",
                "url": redact_url_secrets(url),
                "headers": masked_headers,
            })
        }
        NotificationChannelKind::Apprise { urls } => {
            let masked_urls: Vec<&str> = urls.iter().map(|_| SECRET_MASK).collect();
            json!({
                "type": "apprise",
                "urls": masked_urls,
            })
        }
        NotificationChannelKind::Script { script_name } => json!({
            "type": "script",
            "script_name": script_name,
        }),
        NotificationChannelKind::Desktop => json!({
            "type": "desktop",
        }),
    };
    json!({
        "name": ch.name,
        "enabled": ch.enabled,
        "kind": kind,
        "events": ch.events,
        "categories": ch.categories,
    })
}

fn indexer_to_config_json(idx: &IndexerConfig) -> Value {
    json!({
        "name": idx.name,
        "url": redact_url_secrets(&idx.url),
        "api_key": mask_secret(&idx.api_key),
        "enabled": idx.enabled,
        "categories": idx.categories,
    })
}

fn build_ncenter_config(cfg: &Config) -> Value {
    let desktop_enabled = cfg
        .notifications
        .iter()
        .any(|n| n.enabled && matches!(n.kind, NotificationChannelKind::Desktop));
    let channels: Vec<Value> = cfg
        .notifications
        .iter()
        .map(notification_channel_to_config_json)
        .collect();
    json!({
        "ncenter_enable": if desktop_enabled { 1 } else { 0 },
        "ncenter_cats": ["*"],
        "nscript_parameters": cfg.nscript_parameters,
        "channels": channels,
    })
}

fn build_nscript_config(cfg: &Config) -> Value {
    let script_chan = cfg.notifications.iter().find_map(|n| match &n.kind {
        NotificationChannelKind::Script { script_name } => Some((n, script_name.as_str())),
        _ => None,
    });
    if let Some((chan, script_name)) = script_chan {
        let cats: Vec<String> = if chan.categories.is_empty() {
            vec!["*".to_string()]
        } else {
            chan.categories.clone()
        };
        json!({
            "nscript_enable": chan.enabled,
            "nscript_cats": cats,
            "nscript_script": script_name,
            "nscript_parameters": cfg.nscript_parameters,
        })
    } else {
        json!({
            "nscript_enable": false,
            "nscript_cats": ["*"],
            "nscript_script": "",
            "nscript_parameters": cfg.nscript_parameters,
        })
    }
}

fn build_logging_config_map(cfg: &Config) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("log_level".into(), json!(cfg.logging.clamped_log_level()));
    m.insert(
        "log_dir".into(),
        json!(cfg.effective_log_dir().to_string_lossy()),
    );
    m.insert(
        "max_log_size".into(),
        json!(cfg.logging.clamped_max_log_size()),
    );
    m.insert(
        "log_backups".into(),
        json!(cfg.logging.clamped_log_backups()),
    );
    m.insert("log_to_file".into(), json!(cfg.logging.log_to_file));
    m.insert("log_format".into(), json!(cfg.logging.log_format.as_str()));
    m.insert("api_logging".into(), json!(cfg.logging.api_logging));
    m.insert(
        "logfile".into(),
        json!(cfg.log_file_path().to_string_lossy()),
    );
    m
}

pub(super) fn handle_get_config(
    _engine: &NzbEngine,
    cfg: &Config,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let section = params
        .get("section")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let keyword = params
        .get("keyword")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());

    let mut root = Map::new();
    match section.as_deref() {
        Some("misc") => {
            let mut misc = build_misc_config_map(cfg);
            if let Some(kw) = keyword {
                let mut filtered = Map::new();
                let kl = kw.to_ascii_lowercase();
                if let Some(v) = misc.remove(&kl) {
                    filtered.insert(kl, v);
                }
                root.insert("misc".into(), Value::Object(filtered));
            } else {
                root.insert("misc".into(), Value::Object(misc));
            }
        }
        Some("servers") => {
            let servers: Vec<Value> = cfg
                .servers
                .iter()
                .filter(|s| {
                    keyword
                        .map(|kw| s.name.eq_ignore_ascii_case(kw))
                        .unwrap_or(true)
                })
                .map(|s| server_to_config_json(s, cfg))
                .collect();
            root.insert("servers".into(), Value::Array(servers));
        }
        Some("categories") => {
            let cats: Vec<Value> = cfg
                .categories
                .iter()
                .filter(|c| {
                    keyword
                        .map(|kw| c.name.eq_ignore_ascii_case(kw))
                        .unwrap_or(true)
                })
                .map(category_to_config_json)
                .collect();
            root.insert("categories".into(), Value::Array(cats));
        }
        Some("sorting") => {
            root.insert(
                "sorting".into(),
                serde_json::to_value(&cfg.sorting).unwrap_or_else(|_| json!([])),
            );
        }
        Some("notifications") => {
            let channels: Vec<Value> = cfg
                .notifications
                .iter()
                .map(notification_channel_to_config_json)
                .collect();
            root.insert("notifications".into(), Value::Array(channels));
        }
        Some("rss") => {
            let feeds: Vec<Value> = build_rss_config(cfg)
                .into_iter()
                .filter(|f| {
                    keyword
                        .map(|kw| {
                            f.get("name")
                                .and_then(|v| v.as_str())
                                .map(|n| n.eq_ignore_ascii_case(kw))
                                .unwrap_or(false)
                        })
                        .unwrap_or(true)
                })
                .collect();
            root.insert("rss".into(), Value::Array(feeds));
        }
        Some("scheduling") => {
            root.insert(
                "scheduling".into(),
                serde_json::to_value(&cfg.schedules).unwrap_or_else(|_| json!([])),
            );
        }
        Some("logging") => {
            let mut logging = build_logging_config_map(cfg);
            if let Some(kw) = keyword {
                let mut filtered = Map::new();
                let kl = kw.to_ascii_lowercase();
                if let Some(v) = logging.remove(&kl) {
                    filtered.insert(kl, v);
                }
                root.insert("logging".into(), Value::Object(filtered));
            } else {
                root.insert("logging".into(), Value::Object(logging));
            }
        }
        Some("ncenter") => {
            let mut obj = build_ncenter_config(cfg);
            if let Some(kw) = keyword {
                if let Some(map) = obj.as_object_mut() {
                    let mut filtered = Map::new();
                    let kl = kw.to_ascii_lowercase();
                    if let Some(v) = map.remove(&kl) {
                        filtered.insert(kl, v);
                    }
                    obj = Value::Object(filtered);
                }
            }
            root.insert("ncenter".into(), obj);
        }
        Some("nscript") => {
            let mut obj = build_nscript_config(cfg);
            if let Some(kw) = keyword {
                if let Some(map) = obj.as_object_mut() {
                    let mut filtered = Map::new();
                    let kl = kw.to_ascii_lowercase();
                    if let Some(v) = map.remove(&kl) {
                        filtered.insert(kl, v);
                    }
                    obj = Value::Object(filtered);
                }
            }
            root.insert("nscript".into(), obj);
        }
        Some("proxy") => {
            root.insert("proxy".into(), web_api::proxy_to_safe_json(&cfg.proxy));
        }
        Some("indexers") => {
            let idxs: Vec<Value> = cfg
                .indexers
                .iter()
                .filter(|i| {
                    keyword
                        .map(|kw| i.name.eq_ignore_ascii_case(kw))
                        .unwrap_or(true)
                })
                .map(indexer_to_config_json)
                .collect();
            root.insert("indexers".into(), Value::Array(idxs));
        }
        Some(other) => {
            root.insert(other.to_string(), json!({}));
        }
        None => {
            let cats: Vec<Value> = cfg.categories.iter().map(category_to_config_json).collect();
            let servers: Vec<Value> = cfg
                .servers
                .iter()
                .map(|s| server_to_config_json(s, cfg))
                .collect();
            let idxs: Vec<Value> = cfg.indexers.iter().map(indexer_to_config_json).collect();
            let notifs: Vec<Value> = cfg
                .notifications
                .iter()
                .map(notification_channel_to_config_json)
                .collect();
            root.insert("misc".into(), Value::Object(build_misc_config_map(cfg)));
            root.insert("categories".into(), Value::Array(cats));
            root.insert("servers".into(), Value::Array(servers));
            root.insert(
                "sorting".into(),
                serde_json::to_value(&cfg.sorting).unwrap_or_else(|_| json!([])),
            );
            root.insert("notifications".into(), Value::Array(notifs));
            root.insert("indexers".into(), Value::Array(idxs));
            root.insert("proxy".into(), web_api::proxy_to_safe_json(&cfg.proxy));
            root.insert("rss".into(), Value::Array(build_rss_config(cfg)));
            root.insert(
                "scheduling".into(),
                serde_json::to_value(&cfg.schedules).unwrap_or_else(|_| json!([])),
            );
            root.insert(
                "logging".into(),
                Value::Object(build_logging_config_map(cfg)),
            );
            root.insert("ncenter".into(), build_ncenter_config(cfg));
            root.insert("nscript".into(), build_nscript_config(cfg));
        }
    }

    (StatusCode::OK, json!({ "config": root }))
}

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

fn handle_set_config_server(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let Some(server_name) = params
        .get("keyword")
        .or_else(|| params.get("name"))
        .or_else(|| params.get("value"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    else {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing server 'keyword'" }),
        );
    };

    let cfg_snap = engine.config_snapshot();
    let existing = cfg_snap.servers.iter().find(|s| s.name == server_name);
    let existed = existing.is_some();
    let mut srv = existing.cloned().unwrap_or_else(|| ServerConfig {
        name: server_name.to_string(),
        display_name: server_name.to_string(),
        ..Default::default()
    });

    if let Some(dn) = params
        .get("displayname")
        .or_else(|| params.get("display_name"))
    {
        srv.display_name = dn.trim().to_string();
    }
    if let Some(h) = params.get("host").filter(|s| !s.trim().is_empty()) {
        srv.host = h.trim().to_string();
    }
    if let Some(p) = params
        .get("port")
        .and_then(|s| s.trim().parse::<u16>().ok())
    {
        srv.port = p;
    }
    if parse_bool_param(params.get("clear_username"), false) {
        srv.username.clear();
    } else if let Some(u) = params.get("username") {
        if !u.is_empty() || !existed {
            srv.username = u.clone();
        }
    }
    if parse_bool_param(params.get("clear_password"), false) {
        srv.password.clear();
    } else if let Some(pw) = params.get("password") {
        if pw != SECRET_MASK && (!pw.is_empty() || !existed) {
            srv.password = pw.clone();
        }
    }
    if let Some(ip_v) = params.get("ip_version") {
        srv.ip_version = web_api::parse_ip_version(ip_v);
    }
    if let Some(c) = params
        .get("connections")
        .and_then(|s| s.trim().parse::<usize>().ok())
    {
        srv.connections = c.max(1);
    }
    if let Some(t) = params
        .get("timeout")
        .or_else(|| params.get("timeout_secs"))
        .and_then(|s| s.trim().parse::<u64>().ok())
    {
        srv.timeout_secs = t.max(1);
    }
    if params.contains_key("ssl") {
        srv.ssl = parse_bool_param(params.get("ssl"), srv.ssl);
    }
    if let Some(v) = params
        .get("ssl_verify")
        .and_then(|s| s.trim().parse::<u8>().ok())
    {
        srv.ssl_verify = match v {
            0 => TlsVerifyLevel::Disabled,
            1 => TlsVerifyLevel::Minimal,
            3 => TlsVerifyLevel::Strict,
            _ => TlsVerifyLevel::Medium,
        };
    }
    if let Some(sc) = params.get("ssl_ciphers") {
        srv.ssl_ciphers = sc.trim().to_string();
    }
    if let Some(en) = params.get("enable").or_else(|| params.get("enabled")) {
        srv.enabled = parse_bool_param(Some(en), srv.enabled);
    }
    if params.contains_key("required") {
        srv.required = parse_bool_param(params.get("required"), srv.required);
    }
    if params.contains_key("optional") {
        srv.optional = parse_bool_param(params.get("optional"), srv.optional);
    }
    if let Some(prio) = params
        .get("priority")
        .and_then(|s| s.trim().parse::<u8>().ok())
    {
        srv.priority = prio;
    }
    if let Some(ret) = params
        .get("retention")
        .or_else(|| params.get("retention_days"))
        .and_then(|s| s.trim().parse::<u32>().ok())
    {
        srv.retention_days = ret;
    }
    if let Some(pipe) = params
        .get("pipelining_requests")
        .or_else(|| params.get("pipelining"))
        .or_else(|| params.get("articles_per_request"))
        .and_then(|s| s.trim().parse::<usize>().ok())
    {
        srv.articles_per_request = Some(pipe.max(1));
    }
    if params.contains_key("send_group") {
        srv.send_group = parse_bool_param(params.get("send_group"), srv.send_group);
    }
    if let Some(exp) = params.get("expire_date") {
        let trimmed = exp.trim();
        srv.expire_date = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        };
    }
    if let Some(notes) = params.get("notes") {
        srv.notes = notes.clone();
    }
    if let Some(q) = params.get("quota").or_else(|| params.get("quota_bytes")) {
        let trimmed = q.trim();
        if trimmed.is_empty() {
            srv.quota_bytes = 0;
        } else if let Some((bytes, _)) = parse_speed_limit_spec(trimmed, 0, false) {
            srv.quota_bytes = bytes;
        }
    }

    engine.upsert_server(srv.clone());
    let updated_cfg = engine.config_snapshot();
    (
        StatusCode::OK,
        json!({
            "status": true,
            "config": {
                "servers": [server_to_config_json(&srv, &updated_cfg)],
            }
        }),
    )
}

fn handle_set_config_category(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let Some(cat_name) = params
        .get("keyword")
        .or_else(|| params.get("name"))
        .or_else(|| params.get("value"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    else {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing category 'keyword'" }),
        );
    };

    let cfg_snap = engine.config_snapshot();
    let mut cat = cfg_snap
        .categories
        .iter()
        .find(|c| c.name.eq_ignore_ascii_case(cat_name))
        .cloned()
        .unwrap_or_else(|| CategoryConfig {
            name: cat_name.to_string(),
            order: 10,
            ..Default::default()
        });

    if let Some(order) = params
        .get("order")
        .and_then(|s| s.trim().parse::<i32>().ok())
    {
        cat.order = order;
    }
    if let Some(pp) = params
        .get("pp")
        .and_then(|s| s.trim().parse::<i32>().ok())
        .and_then(PostProcessLevel::from_i32)
    {
        cat.pp = Some(pp);
    }
    if let Some(script) = params.get("script") {
        let trimmed = script.trim();
        cat.script = if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
            None
        } else {
            Some(trimmed.to_string())
        };
    }
    if let Some(dir) = params.get("dir") {
        cat.dir = dir.clone();
    }
    if let Some(prio) = params
        .get("priority")
        .and_then(|s| s.trim().parse::<i32>().ok())
        .and_then(Priority::from_i32)
    {
        cat.priority = Some(prio);
    }
    if let Some(g) = params.get("groups").or_else(|| params.get("newzbin")) {
        cat.groups = g
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }

    engine.upsert_category(cat.clone());
    (
        StatusCode::OK,
        json!({
            "status": true,
            "config": {
                "categories": [category_to_config_json(&cat)],
            }
        }),
    )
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

pub(super) fn handle_set_server(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let Some(raw_name) = params.get("name").filter(|s| !s.trim().is_empty()) else {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing server 'name'" }),
        );
    };
    let name = raw_name.trim();
    let cfg_snap = engine.config_snapshot();
    let existing_srv = cfg_snap.servers.iter().find(|s| s.name == name);
    let existed = existing_srv.is_some();
    let mut srv = existing_srv.cloned().unwrap_or_else(|| ServerConfig {
        name: name.to_string(),
        display_name: name.to_string(),
        timeout_secs: 30,
        ..Default::default()
    });

    if let Some(dn) = params
        .get("displayname")
        .or_else(|| params.get("display_name"))
    {
        srv.display_name = dn.trim().to_string();
    }
    if let Some(h) = params.get("host").filter(|s| !s.trim().is_empty()) {
        srv.host = h.trim().to_string();
    }
    if let Some(p) = params
        .get("port")
        .and_then(|s| s.trim().parse::<u16>().ok())
    {
        srv.port = p;
    }
    if let Some(c) = params
        .get("connections")
        .and_then(|s| s.trim().parse::<usize>().ok())
    {
        srv.connections = c.max(1);
    }
    if let Some(prio) = params
        .get("priority")
        .and_then(|s| s.trim().parse::<u8>().ok())
    {
        srv.priority = prio;
    }
    if params.contains_key("ssl") {
        srv.ssl = parse_bool_param(params.get("ssl"), srv.ssl);
    }
    if let Some(v) = params
        .get("ssl_verify")
        .and_then(|s| s.trim().parse::<u8>().ok())
    {
        srv.ssl_verify = match v {
            0 => TlsVerifyLevel::Disabled,
            1 => TlsVerifyLevel::Minimal,
            3 => TlsVerifyLevel::Strict,
            _ => TlsVerifyLevel::Medium,
        };
    }
    if let Some(sc) = params.get("ssl_ciphers") {
        srv.ssl_ciphers = sc.trim().to_string();
    }
    if let Some(ip_v) = params.get("ip_version") {
        srv.ip_version = web_api::parse_ip_version(ip_v);
    }
    if let Some(en) = params.get("enabled").or_else(|| params.get("enable")) {
        srv.enabled = parse_bool_param(Some(en), srv.enabled);
    }
    if params.contains_key("required") {
        srv.required = parse_bool_param(params.get("required"), srv.required);
    }
    if params.contains_key("optional") {
        srv.optional = parse_bool_param(params.get("optional"), srv.optional);
    }
    if params.contains_key("send_group") {
        srv.send_group = parse_bool_param(params.get("send_group"), srv.send_group);
    }
    if let Some(exp) = params.get("expire_date") {
        let trimmed = exp.trim();
        srv.expire_date = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        };
    }
    if let Some(ret) = params
        .get("retention_days")
        .or_else(|| params.get("retention"))
        .and_then(|s| s.trim().parse::<u32>().ok())
    {
        srv.retention_days = ret;
    }
    if let Some(t) = params
        .get("timeout")
        .or_else(|| params.get("timeout_secs"))
        .and_then(|s| s.trim().parse::<u64>().ok())
    {
        srv.timeout_secs = t.max(1);
    }
    if let Some(pipe_raw) = params
        .get("pipelining_requests")
        .or_else(|| params.get("pipelining"))
        .or_else(|| params.get("articles_per_request"))
    {
        let trimmed = pipe_raw.trim();
        if trimmed.is_empty() {
            srv.articles_per_request = None;
        } else if let Ok(v) = trimmed.parse::<usize>() {
            srv.articles_per_request = Some(v.max(1));
        }
    }
    if let Some(q) = params.get("quota_bytes").or_else(|| params.get("quota")) {
        let trimmed = q.trim();
        if trimmed.is_empty() || trimmed == "0" {
            srv.quota_bytes = 0;
        } else if let Ok(raw) = trimmed.parse::<u64>() {
            srv.quota_bytes = raw;
        } else if let Some((b, _)) = parse_speed_limit_spec(trimmed, 0, false) {
            srv.quota_bytes = b;
        }
    }
    if let Some(notes) = params.get("notes") {
        srv.notes = notes.clone();
    }
    if parse_bool_param(params.get("clear_username"), false) {
        srv.username.clear();
    } else if let Some(u) = params.get("username") {
        if !u.is_empty() || !existed {
            srv.username = u.clone();
        }
    }
    if parse_bool_param(params.get("clear_password"), false) {
        srv.password.clear();
    } else if let Some(pw) = params.get("password") {
        if pw != SECRET_MASK && (!pw.is_empty() || !existed) {
            srv.password = pw.clone();
        }
    }

    engine.upsert_server(srv.clone());
    let updated_cfg = engine.config_snapshot();
    (
        StatusCode::OK,
        json!({
            "status": true,
            "server": server_to_config_json(&srv, &updated_cfg),
        }),
    )
}

pub(super) fn handle_del_server(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let name = params
        .get("name")
        .or_else(|| params.get("value"))
        .map(|s| s.as_str())
        .unwrap_or("");
    let ok = engine.remove_server(name);
    (StatusCode::OK, json!({ "status": ok }))
}

pub(super) fn handle_set_category(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let Some(raw_name) = params.get("name").filter(|s| !s.trim().is_empty()) else {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing category 'name'" }),
        );
    };
    let name = raw_name.trim();
    let cfg_snap = engine.config_snapshot();
    let mut cat = cfg_snap
        .categories
        .iter()
        .find(|c| c.name.eq_ignore_ascii_case(name))
        .cloned()
        .unwrap_or_else(|| CategoryConfig {
            name: name.to_string(),
            order: 10,
            ..Default::default()
        });
    if let Some(ord) = params
        .get("order")
        .and_then(|s| s.trim().parse::<i32>().ok())
    {
        cat.order = ord;
    }
    if let Some(pp_raw) = params.get("pp") {
        let t = pp_raw.trim().to_ascii_lowercase();
        if t.is_empty() || t == "default" || t == "inherit" || t == "-1" {
            cat.pp = None;
        } else if let Some(pp) = t.parse::<i32>().ok().and_then(PostProcessLevel::from_i32) {
            cat.pp = Some(pp);
        }
    }
    if let Some(sc_raw) = params.get("script") {
        let t = sc_raw.trim();
        if t.is_empty() || t.eq_ignore_ascii_case("default") || t.eq_ignore_ascii_case("inherit") {
            cat.script = None;
        } else {
            // Preserve explicit "None" override separately from inherit (None in Option)
            cat.script = Some(t.to_string());
        }
    }
    if let Some(dir) = params.get("dir") {
        cat.dir = dir.clone();
    }
    if let Some(prio_raw) = params.get("priority") {
        let t = prio_raw.trim().to_ascii_lowercase();
        if t.is_empty() || t == "default" || t == "inherit" || t == "-100" {
            cat.priority = None;
        } else if let Some(p) = t.parse::<i32>().ok().and_then(Priority::from_i32) {
            cat.priority = Some(p);
        }
    }
    if let Some(g) = params.get("groups") {
        cat.groups = g
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
    engine.upsert_category(cat.clone());
    (
        StatusCode::OK,
        json!({ "status": true, "category": category_to_config_json(&cat) }),
    )
}

pub(super) fn handle_del_category(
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
