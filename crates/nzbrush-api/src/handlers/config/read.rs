use super::super::format_bandwidth_max;
use crate::web_api;
use axum::http::StatusCode;
use nzbrush_core::config::{
    mask_secret, redact_url_secrets, CategoryConfig, Config, IndexerConfig, IpVersion,
    NotificationChannel, NotificationChannelKind, ServerConfig, TlsVerifyLevel, SECRET_MASK,
};
use nzbrush_engine::engine::NzbEngine;
use serde_json::{json, Map, Value};
use std::collections::HashMap;

pub(super) fn server_to_config_json(s: &ServerConfig, cfg: &Config) -> Value {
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

pub(super) fn category_to_config_json(c: &CategoryConfig) -> Value {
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

pub(in super::super) fn handle_get_config(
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
