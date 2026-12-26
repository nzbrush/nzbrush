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
use std::path::PathBuf;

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
        "pipeline_mode": s.configured_pipeline_mode(),
        "adaptive_pipeline": s.adaptive_pipeline_override.or((!s.adaptive_pipeline).then_some(false)),
        "adaptive_connections":s.adaptive_connections.or((!s.adaptive_pipeline && s.adaptive_pipeline_override.is_none()).then_some(false)),
        "max_pipeline_depth":s.max_pipeline_depth,
        "send_group": if s.send_group { 1 } else { 0 },
        "server_group": s.server_group,"use_proxy":s.use_proxy,"proxy_name":s.proxy_name,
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
        "groups": c.groups,"aliases":c.aliases,
    })
}

fn opt_path_str(p: &Option<PathBuf>) -> String {
    p.as_ref()
        .map(|v| v.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn opt_redacted_url(u: &Option<String>) -> String {
    u.as_deref().map(redact_url_secrets).unwrap_or_default()
}

fn build_misc_config_map(
    cfg: &Config,
    effective_host: &str,
    effective_port: u16,
    pending_restart_fields: &[&'static str],
    cli_overridden_fields: &[&'static str],
) -> Map<String, Value> {
    json_map! {
        "download_dir": cfg.download_dir.to_string_lossy(),
        "complete_dir": cfg.complete_dir.to_string_lossy(),
        "log_dir": opt_path_str(&cfg.logging.log_dir),
        "admin_dir": cfg.admin_dir.to_string_lossy(),
        "script_dir": opt_path_str(&cfg.script_dir),
        "dirscan_dir": opt_path_str(&cfg.watch_dir),
        "nzb_backup_dir": opt_path_str(&cfg.nzb_backup_dir),
        "host": effective_host,
        "port": effective_port,
        "url_base": cfg.url_base,
        "quota_timezone":cfg.quota_timezone,
        "postproc_priority_supported": cfg!(target_os="linux"),
        "quota_day": cfg.quota_day,
        "preserve_paused_state": cfg.preserve_paused_state,
        "pause_on_post_processing": cfg.pause_on_post_processing,
        "queue_complete_pers": cfg.queue_complete_pers,
        "enable_par_cleanup": cfg.enable_par_cleanup,
        "process_unpacked_par2": cfg.process_unpacked_par2,
        "enable_unrar": cfg.enable_unrar,
        "enable_7zip": cfg.enable_7zip,
        "enable_tar": cfg.enable_tar,
        "fulldisk_autoresume": cfg.fulldisk_autoresume,
        "wait_for_dfolder": cfg.wait_for_dfolder,
        "wait_ext_drive": cfg.wait_ext_drive,
        "enable_filejoin": cfg.enable_filejoin,
        "enable_tsjoin": cfg.enable_tsjoin,
        "auto_sort": cfg.auto_sort,
        "extension_allowlist": cfg.extension_allowlist,
        "permissions": cfg.permissions,
        "dupes_propercheck": cfg.dupes_propercheck,
        "warn_dupl_jobs": cfg.warn_dupl_jobs,
        "backup_for_duplicates": cfg.backup_for_duplicates,
        "enable_season_sorting": cfg.enable_season_sorting,
        "ext_rename_ignore": cfg.ext_rename_ignore,
        "max_foldername_length": cfg.max_foldername_length,
        "ignore_unrar_dates": cfg.ignore_unrar_dates,
        "par2_file_threads": cfg.par2_file_threads,
        "direct_unpack_threads": cfg.direct_unpack_threads,
        "no_penalties": cfg.no_penalties,
        "ipv6_servers": cfg.ipv6_servers,
        "outgoing_nntp_ip": cfg.outgoing_nntp_ip,
        "fast_fail": cfg.fast_fail,
        "pause_on_missing_data": cfg.pause_on_missing_data,
        "req_completion_rate": cfg.req_completion_rate,
        "direct_decode": cfg.direct_decode,
        "nomedia_marker": cfg.nomedia_marker,
        "rss_odd_titles": cfg.rss_odd_titles,
        "auto_browser": cfg.auto_browser,
        "ipv6_hosting": cfg.ipv6_hosting,
        "api_warnings": cfg.api_warnings,
        "helpful_warnings": cfg.helpful_warnings,
        "check_new_rel": cfg.check_new_rel,
        "keep_awake_supported": cfg!(any(target_os="macos",windows)),
        "keep_awake": cfg.keep_awake,
        "nice": cfg.nice,
        "ionice": cfg.ionice,
        "disable_archive": cfg.disable_archive,
        "tray_icon": cfg.tray_icon,
        "publish_conflict": cfg.publish_conflict,
        "overwrite_files": cfg.publish_conflict==nzbrush_core::config::PublishConflict::Overwrite,
        "folder_rename": cfg.folder_rename,
        "start_paused": cfg.start_paused,
        "rss_filenames": cfg.rss_filenames,
        "max_url_retries": cfg.max_url_retries,
        "size_limit": cfg.size_limit,
        "replace_underscores": cfg.replace_underscores,
        "enable_all_par": cfg.enable_all_par,
        "complete_free": cfg.complete_free,
        "download_free": cfg.min_free_space_bytes,
        "allow_incomplete_nzb": cfg.allow_incomplete_nzb,
        "web_session_lifetime":cfg.web_session_lifetime,
        "storage_io_profile":cfg.storage_io_profile,
        "adaptive_pipeline":cfg.adaptive_pipeline,
        "max_pipeline_depth":cfg.max_pipeline_depth,
        "adaptive_connections":cfg.adaptive_connections,
        "tail_hedging":cfg.tail_hedging,
        "tail_hedge_delay_ms":cfg.tail_hedge_delay_ms,
        "max_concurrent_downloads":cfg.max_concurrent_downloads,
        "max_concurrent_unpack":cfg.max_concurrent_unpack,
        "download_timeline":cfg.download_timeline,
        "direct_write": cfg.direct_write,
        "hard_linking":cfg.hard_linking,
        "hard_linking_ignore_ext":cfg.hard_linking_ignore_ext,
        "direct_unpack": cfg.direct_unpack,
        "deobfuscate_final_filenames": cfg.deobfuscate_final_filenames,
        "bandwidth_limit_bps": cfg.bandwidth_limit_bps,
        "bandwidth_max": format_bandwidth_max(cfg.bandwidth_max_bps),
        "bandwidth_perc": cfg.speedlimit_percent.unwrap_or(100),
        "cache_limit": format_bandwidth_max(cfg.article_cache_limit_bytes as u64),
        "config_lock": cfg.config_lock,
        "top_only": cfg.top_only,
        "sfv_check": cfg.sfv_check,
        "flat_unpack": cfg.flat_unpack,
        "enable_recursive": cfg.recursive_unpack,
        "keep_broken_archives": cfg.keep_broken_archives,
        "fail_hopeless_jobs": cfg.fail_hopeless_jobs,
        "watch_stable_secs": cfg.watch_stable_secs,
        "article_retry_ms": cfg.article_retry_ms,
        "article_read_kib": cfg.article_read_kib,
        "max_art_tries": cfg.max_art_tries,
        "pre_check": cfg.pre_check,
        "propagation_delay": cfg.propagation_delay_mins,
        "rss_rate": cfg.rss_rate_mins,
        "rss_rate_secs": cfg.rss_rate_secs,
        "script_can_fail": cfg.script_can_fail,
        "replace_spaces": cfg.replace_spaces,
        "replace_dots": cfg.replace_dots,
        "quota_size": if cfg.quota_size_bytes == 0 {
            String::new()
        } else {
            format_bandwidth_max(cfg.quota_size_bytes)
        },
        "quota_resume": cfg.quota_resume,
        "socks5_proxy_url": opt_redacted_url(&cfg.proxy.socks5_url),
        "http_proxy": opt_redacted_url(&cfg.proxy.http_proxy),
        "https_proxy": opt_redacted_url(&cfg.proxy.https_proxy),
        "pre_script": cfg.pre_script.as_deref().unwrap_or("None"),
        "end_queue_script": cfg.end_queue_script.as_deref().unwrap_or("None"),
        "extensions": nzbrush_engine::scripts::extensions::discover(cfg),
        "script_env_prefixes": cfg.script_env_prefixes,
        "inet_exposure": cfg.inet_exposure as u8,
        "clients": super::clients::list(cfg),
        "api_key": mask_secret(&cfg.api_key),
        "nzb_key": mask_secret(&cfg.nzb_key),
        "web_username": cfg.web_username,
        "web_password": mask_secret(&cfg.web_password),
        "has_web_login": !cfg.web_username.trim().is_empty() && !cfg.web_password.is_empty(),
        "search_enabled": cfg.search_enabled,
        "language": cfg.language,
        "ui_color_scheme": cfg.ui_color_scheme,
        "ui_theme": cfg.ui_theme,
        "ui_refresh_secs": cfg.ui_refresh_secs,
        "history_retention": cfg.history_retention,
        "default_pp": cfg.default_pp.as_i32(),
        "new_nzb_on_failure": cfg.new_nzb_on_failure,
        "par2_quick_verify": cfg.par2_streaming_verify,
        "par2_streaming_verify": cfg.par2_streaming_verify,
        "par2_full_md5_verify": cfg.par2_full_md5_verify,
        "par2_inplace": cfg.par2_inplace,
        "postproc_strategy": cfg.effective_postproc_strategy(),
        "sequential_postproc": cfg.effective_postproc_strategy() == nzbrush_core::config::PostprocStrategy::Serial,
        "pause_on_repair": cfg.pause_on_repair,
        "pause_on_unpack": cfg.pause_on_unpack,
        "pause_on_script": cfg.pause_on_script,
        "postproc_success_scripts": cfg.postproc_success_scripts,
        "postproc_failure_scripts": cfg.postproc_failure_scripts,
        "par2_time_limit_secs": cfg.par2_time_limit_secs,
        "par2_threads": cfg.par2_threads,
        "par2_memory_mb": cfg.par2_memory_mb,
        "quick_check_ext_ignore": cfg.quick_check_ext_ignore,
        "only_process_verified": cfg.only_process_verified,
        "pause_on_pwrar": cfg.pause_on_pwrar as u8,
        "replace_illegal": cfg.replace_illegal,
        "cleanup_list": cfg.cleanup_list,
        "unwanted_extensions": cfg.unwanted_extensions,
        "unwanted_extensions_mode": cfg.unwanted_extensions_mode as u8,
        "ignore_samples": cfg.ignore_samples,
        "no_dupes": cfg.no_dupes as u8,
        "no_series_dupes": cfg.no_series_dupes as u8,
        "no_smart_dupes": cfg.no_smart_dupes as u8,
        "quota_period": cfg.quota_period,
        "disconnect_on_empty_queue": cfg.disconnect_on_empty_queue,
        "watch_dir_scan_secs": cfg.watch_dir_scan_secs,
        "min_free_space_bytes": cfg.min_free_space_bytes,
        "password_file": opt_path_str(&cfg.password_file),
        "allowed_root_dirs": cfg
            .allowed_root_dirs
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect::<Vec<_>>(),
        "script_timeout_secs": cfg.script_timeout_secs,
        "nscript_parameters": cfg.nscript_parameters,
        "api_logging": cfg.logging.api_logging,
        "auto_backup_enabled": cfg.auto_backup.enabled,
        "auto_backup_interval": cfg.auto_backup.interval,
        "auto_backup_retention": cfg.auto_backup.retention_count,
        "auto_backup_include_config": cfg.auto_backup.include_config,
        "auto_backup_include_state_db": cfg.auto_backup.include_state_db,
        "pending_restart": !pending_restart_fields.is_empty(),
        "pending_restart_fields": pending_restart_fields,
        "cli_overridden_fields": cli_overridden_fields,
    }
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
                "cert_verification": f.cert_verification, "feed_script": f.feed_script, "dupe_by_media": f.dupe_by_media, "dupe_score": f.dupe_score,
                "poll_minutes": f.poll_minutes, "category_source": f.category_source, "download_initial": f.download_initial, "is_cart": f.is_cart,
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
        NotificationChannelKind::Apprise { urls } => json!({
            "type": "apprise",
            "urls": urls.iter().map(|_| SECRET_MASK).collect::<Vec<_>>(),
        }),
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

fn indexer_to_config_json(engine: &NzbEngine, idx: &IndexerConfig) -> Value {
    let quota = engine.indexer_api_quota_status(idx);
    json!({
        "id": idx.id,
        "credential_version": idx.credential_version,
        "revision": idx.revision,
        "name": idx.name,
        "url": redact_url_secrets(&idx.url),
        "api_key": mask_secret(&idx.api_key),
        "api_key_configured": !idx.api_key.is_empty(),
        "enabled": idx.enabled,
        "categories": idx.categories,
        "use_proxy": idx.use_proxy,
        "api_limit_count": idx.api_limit_count,
        "api_limit_window_hours": idx.api_limit_window_hours,
        "api_calls_used": quota.used,
        "api_limit_remaining": quota.remaining,
        "api_limit_exceeded": quota.exceeded,
        "api_limit_retry_after_secs": quota.retry_after_secs,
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
    let (enabled, cats, script_name) = match script_chan {
        Some((chan, name)) => {
            let cats = if chan.categories.is_empty() {
                vec!["*".to_string()]
            } else {
                chan.categories.clone()
            };
            (chan.enabled, cats, name)
        }
        None => (false, vec!["*".to_string()], ""),
    };
    json!({
        "nscript_enable": enabled,
        "nscript_cats": cats,
        "nscript_script": script_name,
        "nscript_parameters": cfg.nscript_parameters,
    })
}

fn build_logging_config(cfg: &Config) -> Value {
    json!({
        "log_level": cfg.logging.clamped_log_level(),
        "log_dir": cfg.effective_log_dir().to_string_lossy(),
        "max_log_size": cfg.logging.clamped_max_log_size(),
        "log_backups": cfg.logging.clamped_log_backups(),
        "log_to_file": cfg.logging.log_to_file,
        "log_format": cfg.logging.log_format.as_str(),
        "api_logging": cfg.logging.api_logging,
        "logfile": cfg.log_file_path().to_string_lossy(),
    })
}

fn filter_object_keyword(mut val: Value, keyword: Option<&str>) -> Value {
    let Some(kw) = keyword else {
        return val;
    };
    let mut filtered = Map::new();
    if let Some(map) = val.as_object_mut() {
        let kl = kw.to_ascii_lowercase();
        if let Some(v) = map.remove(&kl) {
            filtered.insert(kl, v);
        }
    }
    Value::Object(filtered)
}

pub(in super::super) fn handle_get_config(
    engine: &NzbEngine,
    cfg: &Config,
    params: &HashMap<String, String>,
    local: bool,
) -> (StatusCode, Value) {
    let section = params
        .get("section")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let keyword = params
        .get("keyword")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());

    let matches_kw = |name: &str| keyword.is_none_or(|kw| name.eq_ignore_ascii_case(kw));
    let pending_restart_fields = engine.pending_restart_fields();
    let cli_overridden_fields = engine.cli_overridden_fields();
    let effective_host = engine.effective_host();
    let effective_port = engine.effective_port();

    let mut root = Map::new();
    match section.as_deref() {
        Some("misc") => {
            root.insert(
                "misc".into(),
                filter_object_keyword(
                    Value::Object(build_misc_config_map(
                        cfg,
                        &effective_host,
                        effective_port,
                        &pending_restart_fields,
                        &cli_overridden_fields,
                    )),
                    keyword,
                ),
            );
        }
        Some("servers") => {
            let servers: Vec<Value> = cfg
                .servers
                .iter()
                .filter(|s| matches_kw(&s.name))
                .map(|s| server_to_config_json(s, cfg))
                .collect();
            root.insert("servers".into(), Value::Array(servers));
        }
        Some("categories") => {
            let cats: Vec<Value> = cfg
                .categories
                .iter()
                .filter(|c| matches_kw(&c.name))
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
                    keyword.is_none_or(|kw| {
                        f.get("name")
                            .and_then(|v| v.as_str())
                            .is_some_and(|n| n.eq_ignore_ascii_case(kw))
                    })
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
            root.insert(
                "logging".into(),
                filter_object_keyword(build_logging_config(cfg), keyword),
            );
        }
        Some("ncenter") => {
            root.insert(
                "ncenter".into(),
                filter_object_keyword(build_ncenter_config(cfg), keyword),
            );
        }
        Some("nscript") => {
            root.insert(
                "nscript".into(),
                filter_object_keyword(build_nscript_config(cfg), keyword),
            );
        }
        Some("proxy") => {
            root.insert("proxy".into(), web_api::proxy_to_safe_json(&cfg.proxy));
        }
        Some("indexers") => {
            let idxs: Vec<Value> = cfg
                .indexers
                .iter()
                .filter(|i| matches_kw(&i.name))
                .map(|i| indexer_to_config_json(engine, i))
                .collect();
            root.insert("indexers".into(), Value::Array(idxs));
        }
        Some(other) => {
            root.insert(other.to_string(), json!({}));
        }
        None => {
            root.insert(
                "misc".into(),
                Value::Object(build_misc_config_map(
                    cfg,
                    &effective_host,
                    effective_port,
                    &pending_restart_fields,
                    &cli_overridden_fields,
                )),
            );
            root.insert(
                "categories".into(),
                Value::Array(cfg.categories.iter().map(category_to_config_json).collect()),
            );
            root.insert(
                "servers".into(),
                Value::Array(
                    cfg.servers
                        .iter()
                        .map(|s| server_to_config_json(s, cfg))
                        .collect(),
                ),
            );
            root.insert(
                "sorting".into(),
                serde_json::to_value(&cfg.sorting).unwrap_or_else(|_| json!([])),
            );
            root.insert(
                "notifications".into(),
                Value::Array(
                    cfg.notifications
                        .iter()
                        .map(notification_channel_to_config_json)
                        .collect(),
                ),
            );
            root.insert(
                "indexers".into(),
                Value::Array(
                    cfg.indexers
                        .iter()
                        .map(|i| indexer_to_config_json(engine, i))
                        .collect(),
                ),
            );
            root.insert("proxy".into(), web_api::proxy_to_safe_json(&cfg.proxy));
            root.insert("rss".into(), Value::Array(build_rss_config(cfg)));
            root.insert(
                "scheduling".into(),
                serde_json::to_value(&cfg.schedules).unwrap_or_else(|_| json!([])),
            );
            root.insert("logging".into(), build_logging_config(cfg));
            root.insert("ncenter".into(), build_ncenter_config(cfg));
            root.insert("nscript".into(), build_nscript_config(cfg));
        }
    }

    if local {
        if let Some(Value::Object(misc)) = root.get_mut("misc") {
            if matches_kw("xff_trusted_hosts") {
                misc.insert("xff_trusted_hosts".into(), json!(cfg.xff_trusted_hosts));
            }
            if matches_kw("local_ranges") {
                misc.insert("local_ranges".into(), json!(cfg.local_ranges));
            }
            if matches_kw("host_whitelist") {
                misc.insert("host_whitelist".into(), json!(cfg.host_whitelist));
            }
            if matches_kw("selftest_host") {
                misc.insert("selftest_host".into(), json!(cfg.selftest_host));
            }
            if matches_kw("enable_broadcast") {
                misc.insert("enable_broadcast".into(), json!(cfg.enable_broadcast));
            }
            if matches_kw("ssdp_broadcast_interval") {
                misc.insert(
                    "ssdp_broadcast_interval".into(),
                    json!(cfg.ssdp_broadcast_interval),
                );
            }
            if matches_kw("verify_xff_header") {
                misc.insert("verify_xff_header".into(), json!(cfg.verify_xff_header));
            }
            if matches_kw("x_frame_options") {
                misc.insert("x_frame_options".into(), json!(cfg.x_frame_options));
            }
            if matches_kw("frame_ancestors") {
                misc.insert("frame_ancestors".into(), json!(cfg.frame_ancestors));
            }
            if matches_kw("ipv6_staging") {
                misc.insert("ipv6_staging".into(), json!(cfg.ipv6_staging));
            }
            if matches_kw("selftest_path") {
                misc.insert("selftest_path".into(), json!(cfg.selftest_path));
            }
            if matches_kw("https_ca_pem") {
                misc.insert("https_ca_pem".into(), json!(cfg.proxy.https_ca_pem));
            }
            if matches_kw("backup_dir") {
                misc.insert("backup_dir".into(), json!(opt_path_str(&cfg.backup_dir)));
            }
        }
    }

    (
        StatusCode::OK,
        json!({
            "config": root,
            "restart_requested": engine.restart_requested(),
            "pending_restart": !pending_restart_fields.is_empty(),
            "pending_restart_fields": pending_restart_fields,
        }),
    )
}
