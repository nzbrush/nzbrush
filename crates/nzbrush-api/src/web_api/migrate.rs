use super::helpers::parse_bool_param;
use crate::MAX_MIGRATE_INI_BYTES;
use axum::http::StatusCode;
use nzbrush_core::config::{
    collect_config_secrets, collect_url_secret_values, redact_urls_in_text, scrub_secrets_in_text,
    CategoryConfig, Config, NotificationChannelKind, ServerConfig, SECRET_MASK,
};
use nzbrush_core::error::NzbError;
use nzbrush_core::migrate::{import_legacy_ini_with_context, MigrationReport};
use nzbrush_engine::engine::NzbEngine;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::path::Path;

fn extract_ini_text(
    params: &HashMap<String, String>,
    uploaded: Option<&(String, Vec<u8>)>,
) -> Result<String, (StatusCode, Value)> {
    let raw = if let Some((_, bytes)) = uploaded {
        if bytes.len() > MAX_MIGRATE_INI_BYTES {
            return Err((
                StatusCode::PAYLOAD_TOO_LARGE,
                json!({
                    "status": false,
                    "error": format!(
                        "INI payload exceeds maximum size of {MAX_MIGRATE_INI_BYTES} bytes"
                    ),
                }),
            ));
        }
        let s = std::str::from_utf8(bytes).map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                json!({
                    "status": false,
                    "error": "Uploaded INI file must be valid UTF-8 text",
                }),
            )
        })?;
        s.strip_prefix('\u{feff}').unwrap_or(s).to_string()
    } else if let Some(text) = params.get("ini_text") {
        if text.len() > MAX_MIGRATE_INI_BYTES {
            return Err((
                StatusCode::PAYLOAD_TOO_LARGE,
                json!({
                    "status": false,
                    "error": format!(
                        "INI payload exceeds maximum size of {MAX_MIGRATE_INI_BYTES} bytes"
                    ),
                }),
            ));
        }
        text.strip_prefix('\u{feff}').unwrap_or(text).to_string()
    } else {
        return Err((
            StatusCode::BAD_REQUEST,
            json!({
                "status": false,
                "error": "Missing 'ini_text' or uploaded INI file",
            }),
        ));
    };

    if raw.trim().is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            json!({
                "status": false,
                "error": "INI content is empty",
            }),
        ));
    }

    Ok(raw)
}

fn is_trivial_ini_value(val: &str) -> bool {
    matches!(
        val.trim().to_ascii_lowercase().as_str(),
        "" | "0" | "1" | "true" | "false" | "yes" | "no" | "none" | "off" | "on"
    )
}

fn is_sensitive_ini_key(key: &str) -> bool {
    if matches!(
        key,
        "password_file" | "pause_on_pwrar" | "check_new_rel" | "disable_key"
    ) || key.starts_with("enable_")
        || key.ends_with("_enable")
    {
        return false;
    }
    matches!(
        key,
        "password"
            | "pwd"
            | "pass"
            | "api_key"
            | "apikey"
            | "nzb_key"
            | "nzbkey"
            | "email_pwd"
            | "web_password"
            | "rating_api_key"
            | "apprise_urls"
            | "socks5_proxy_url"
    ) || key.contains("password")
        || key.contains("secret")
        || key.contains("token")
        || key.contains("api_key")
        || key.contains("apikey")
        || key.contains("nzb_key")
        || key.ends_with("_pwd")
        || key.ends_with("_key")
}

fn push_secret(secrets: &mut Vec<String>, candidate: &str) {
    let trimmed = candidate.trim();
    if trimmed.is_empty() || trimmed == SECRET_MASK || is_trivial_ini_value(trimmed) {
        return;
    }
    secrets.push(trimmed.to_string());
}

fn collect_ini_secrets(parsed: &Config, raw_ini: &str) -> Vec<String> {
    let mut secrets = collect_config_secrets(parsed);

    let defaults = Config::default();
    if parsed.api_key != defaults.api_key {
        push_secret(&mut secrets, &parsed.api_key);
    }
    if parsed.nzb_key != defaults.nzb_key {
        push_secret(&mut secrets, &parsed.nzb_key);
    }
    push_secret(&mut secrets, &parsed.web_password);

    for srv in &parsed.servers {
        push_secret(&mut secrets, &srv.password);
    }
    for proxy_url in [
        parsed.proxy.socks5_url.as_deref(),
        parsed.proxy.http_proxy.as_deref(),
        parsed.proxy.https_proxy.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        secrets.extend(collect_url_secret_values(proxy_url));
    }
    for notif in &parsed.notifications {
        match &notif.kind {
            NotificationChannelKind::Smtp { password, .. } => {
                push_secret(&mut secrets, password);
            }
            NotificationChannelKind::Apprise { urls } => {
                for u in urls {
                    push_secret(&mut secrets, u);
                    secrets.extend(collect_url_secret_values(u));
                }
            }
            NotificationChannelKind::Webhook { url, headers } => {
                secrets.extend(collect_url_secret_values(url));
                for v in headers.values() {
                    push_secret(&mut secrets, v);
                }
            }
            NotificationChannelKind::Script { .. } | NotificationChannelKind::Desktop => {}
        }
    }

    for raw_line in raw_ini.lines() {
        let line = raw_line.trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with(';')
            || line.starts_with('[')
        {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().trim_matches('"').trim_matches('\'').trim();
            if val.contains("://") {
                secrets.extend(collect_url_secret_values(val));
            }
            if is_sensitive_ini_key(&key) {
                if key == "apprise_urls" {
                    for part in val.split(',') {
                        push_secret(&mut secrets, part);
                        secrets.extend(collect_url_secret_values(part));
                    }
                } else {
                    push_secret(&mut secrets, val);
                }
            }
        }
    }

    secrets.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    secrets.dedup();
    secrets
}

fn scrub_warnings(warnings: &[String], secrets: &[String]) -> Vec<String> {
    warnings
        .iter()
        .map(|w| scrub_secrets_in_text(&redact_urls_in_text(w), secrets))
        .collect()
}

fn imported_categories<'a>(parsed: &'a Config, report: &MigrationReport) -> &'a [CategoryConfig] {
    if report.imported_categories.is_empty() {
        &[]
    } else {
        &parsed.categories
    }
}

fn preview_base_dir(cfg: &Config) -> std::path::PathBuf {
    cfg.admin_dir
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| cfg.admin_dir.clone())
}

#[derive(Debug, Clone, Serialize)]
struct SwitchPlanItem {
    name: &'static str,
    current: Value,
    incoming: Value,
    action: &'static str,
}

fn push_switch_plan_item(
    plan: &mut Vec<SwitchPlanItem>,
    imported_keys: &HashSet<String>,
    name: &'static str,
    current: Value,
    incoming: Value,
) {
    if !imported_keys.contains(name) {
        return;
    }
    let action = if current != incoming {
        "update"
    } else {
        "unchanged"
    };
    plan.push(SwitchPlanItem {
        name,
        current,
        incoming,
        action,
    });
}

fn build_switch_plan(
    live_cfg: &Config,
    parsed_cfg: &Config,
    imported_keys: &HashSet<String>,
    warnings: &mut Vec<String>,
) -> Vec<SwitchPlanItem> {
    let mut plan = Vec::new();
    macro_rules! include_switch {
        ($field:ident) => {
            push_switch_plan_item(
                &mut plan,
                imported_keys,
                stringify!($field),
                json!(live_cfg.$field),
                json!(parsed_cfg.$field),
            );
        };
    }
    include_switch!(bandwidth_limit_bps);
    include_switch!(article_cache_limit_bytes);
    include_switch!(par2_time_limit_secs);
    include_switch!(pause_on_repair);
    include_switch!(pause_on_unpack);
    include_switch!(pause_on_script);
    include_switch!(default_pp);
    include_switch!(min_free_space_bytes);
    include_switch!(complete_free);
    include_switch!(watch_dir_scan_secs);
    include_switch!(propagation_delay_mins);
    include_switch!(par2_threads);
    include_switch!(no_dupes);
    include_switch!(no_smart_dupes);
    include_switch!(no_series_dupes);
    include_switch!(pause_on_pwrar);
    include_switch!(ignore_samples);
    include_switch!(cleanup_list);
    include_switch!(quick_check_ext_ignore);
    push_switch_plan_item(
        &mut plan,
        imported_keys,
        "api_logging",
        json!(live_cfg.logging.api_logging),
        json!(parsed_cfg.logging.api_logging),
    );
    include_switch!(quota_day);
    include_switch!(preserve_paused_state);
    include_switch!(pause_on_post_processing);
    include_switch!(queue_complete_pers);
    include_switch!(enable_par_cleanup);
    include_switch!(process_unpacked_par2);
    include_switch!(enable_unrar);
    include_switch!(enable_7zip);
    include_switch!(enable_tar);
    include_switch!(fulldisk_autoresume);
    include_switch!(wait_for_dfolder);
    include_switch!(wait_ext_drive);
    include_switch!(enable_filejoin);
    include_switch!(enable_tsjoin);
    include_switch!(auto_sort);
    include_switch!(unwanted_extensions);
    include_switch!(unwanted_extensions_mode);
    include_switch!(extension_allowlist);
    include_switch!(permissions);
    include_switch!(dupes_propercheck);
    include_switch!(warn_dupl_jobs);
    include_switch!(backup_for_duplicates);
    include_switch!(enable_season_sorting);
    include_switch!(ext_rename_ignore);
    include_switch!(max_foldername_length);
    include_switch!(ignore_unrar_dates);
    include_switch!(par2_file_threads);
    include_switch!(direct_unpack_threads);
    include_switch!(no_penalties);
    include_switch!(ipv6_servers);
    include_switch!(outgoing_nntp_ip);
    include_switch!(fast_fail);
    include_switch!(req_completion_rate);
    include_switch!(direct_decode);
    include_switch!(par2_streaming_verify);
    include_switch!(quota_resume);
    include_switch!(nomedia_marker);
    include_switch!(rss_odd_titles);
    include_switch!(auto_browser);
    include_switch!(ipv6_hosting);
    include_switch!(api_warnings);
    include_switch!(helpful_warnings);
    include_switch!(keep_awake);
    include_switch!(nice);
    include_switch!(ionice);
    include_switch!(disable_archive);
    include_switch!(tray_icon);
    include_switch!(folder_rename);
    include_switch!(start_paused);
    include_switch!(rss_filenames);
    include_switch!(max_url_retries);
    include_switch!(size_limit);
    include_switch!(replace_underscores);
    include_switch!(enable_all_par);
    include_switch!(new_nzb_on_failure);
    include_switch!(direct_write);
    include_switch!(replace_spaces);
    include_switch!(replace_dots);
    include_switch!(allow_incomplete_nzb);
    include_switch!(fail_hopeless_jobs);
    include_switch!(sfv_check);
    include_switch!(script_can_fail);
    include_switch!(deobfuscate_final_filenames);
    include_switch!(disconnect_on_empty_queue);
    include_switch!(only_process_verified);
    include_switch!(replace_illegal);
    push_switch_plan_item(
        &mut plan,
        imported_keys,
        "direct_unpack",
        json!(live_cfg.direct_unpack),
        json!(parsed_cfg.direct_unpack),
    );
    push_switch_plan_item(
        &mut plan,
        imported_keys,
        "flat_unpack",
        json!(live_cfg.flat_unpack),
        json!(parsed_cfg.flat_unpack),
    );
    push_switch_plan_item(
        &mut plan,
        imported_keys,
        "recursive_unpack",
        json!(live_cfg.recursive_unpack),
        json!(parsed_cfg.recursive_unpack),
    );
    push_switch_plan_item(
        &mut plan,
        imported_keys,
        "pre_check",
        json!(live_cfg.pre_check),
        json!(parsed_cfg.pre_check),
    );
    push_switch_plan_item(
        &mut plan,
        imported_keys,
        "top_only",
        json!(live_cfg.top_only),
        json!(parsed_cfg.top_only),
    );
    push_switch_plan_item(
        &mut plan,
        imported_keys,
        "max_art_tries",
        json!(live_cfg.max_art_tries),
        json!(parsed_cfg.max_art_tries),
    );
    push_switch_plan_item(
        &mut plan,
        imported_keys,
        "history_retention",
        json!(live_cfg.history_retention),
        json!(parsed_cfg.history_retention),
    );
    push_switch_plan_item(
        &mut plan,
        imported_keys,
        "quota_period",
        json!(live_cfg.quota_period),
        json!(parsed_cfg.quota_period),
    );
    push_switch_plan_item(
        &mut plan,
        imported_keys,
        "quota_size",
        json!(live_cfg.quota_size_bytes),
        json!(parsed_cfg.quota_size_bytes),
    );
    // Validate the effective pair, including any live half omitted from the INI.
    let incoming = |key: &str| plan.iter().any(|item| item.name == key);
    let period = if incoming("quota_period") {
        parsed_cfg.quota_period
    } else {
        live_cfg.quota_period
    };
    let day = if incoming("quota_day") {
        &parsed_cfg.quota_day
    } else {
        &live_cfg.quota_day
    };
    if (incoming("quota_period") || incoming("quota_day")) && period.reset_at(day).is_none() {
        warnings.push("Invalid quota_day for quota_period; keeping existing quota schedule".into());
        plan.retain(|item| !matches!(item.name, "quota_period" | "quota_day"));
    }
    plan
}

fn apply_switch_plan(
    candidate: &mut Config,
    parsed_cfg: &Config,
    plan: &[SwitchPlanItem],
) -> usize {
    let mut applied = 0usize;
    for item in plan {
        match item.name {
            "bandwidth_limit_bps" => {
                candidate.bandwidth_limit_bps = parsed_cfg.bandwidth_limit_bps;
                candidate.speedlimit_percent = None;
            }
            "article_cache_limit_bytes" => {
                candidate.article_cache_limit_bytes = parsed_cfg.article_cache_limit_bytes
            }
            "par2_time_limit_secs" => {
                candidate.par2_time_limit_secs = parsed_cfg.par2_time_limit_secs
            }
            "pause_on_repair" => candidate.pause_on_repair = parsed_cfg.pause_on_repair,
            "pause_on_unpack" => candidate.pause_on_unpack = parsed_cfg.pause_on_unpack,
            "pause_on_script" => candidate.pause_on_script = parsed_cfg.pause_on_script,
            "default_pp" => candidate.default_pp = parsed_cfg.default_pp,
            "min_free_space_bytes" => {
                candidate.min_free_space_bytes = parsed_cfg.min_free_space_bytes
            }
            "complete_free" => candidate.complete_free = parsed_cfg.complete_free,
            "watch_dir_scan_secs" => candidate.watch_dir_scan_secs = parsed_cfg.watch_dir_scan_secs,
            "propagation_delay_mins" => {
                candidate.propagation_delay_mins = parsed_cfg.propagation_delay_mins
            }
            "par2_threads" => candidate.par2_threads = parsed_cfg.par2_threads,
            "no_dupes" => candidate.no_dupes = parsed_cfg.no_dupes,
            "no_smart_dupes" => candidate.no_smart_dupes = parsed_cfg.no_smart_dupes,
            "no_series_dupes" => candidate.no_series_dupes = parsed_cfg.no_series_dupes,
            "pause_on_pwrar" => candidate.pause_on_pwrar = parsed_cfg.pause_on_pwrar,
            "ignore_samples" => candidate.ignore_samples = parsed_cfg.ignore_samples,
            "cleanup_list" => candidate.cleanup_list.clone_from(&parsed_cfg.cleanup_list),
            "quick_check_ext_ignore" => candidate
                .quick_check_ext_ignore
                .clone_from(&parsed_cfg.quick_check_ext_ignore),
            "api_logging" => candidate.logging.api_logging = parsed_cfg.logging.api_logging,
            "quota_day" => candidate.quota_day = parsed_cfg.quota_day.clone(),
            "preserve_paused_state" => {
                candidate.preserve_paused_state = parsed_cfg.preserve_paused_state
            }
            "pause_on_post_processing" => {
                candidate.pause_on_post_processing = parsed_cfg.pause_on_post_processing
            }
            "queue_complete_pers" => candidate.queue_complete_pers = parsed_cfg.queue_complete_pers,
            "enable_par_cleanup" => candidate.enable_par_cleanup = parsed_cfg.enable_par_cleanup,
            "process_unpacked_par2" => {
                candidate.process_unpacked_par2 = parsed_cfg.process_unpacked_par2
            }
            "enable_unrar" => candidate.enable_unrar = parsed_cfg.enable_unrar,
            "enable_7zip" => candidate.enable_7zip = parsed_cfg.enable_7zip,
            "enable_tar" => candidate.enable_tar = parsed_cfg.enable_tar,
            "fulldisk_autoresume" => candidate.fulldisk_autoresume = parsed_cfg.fulldisk_autoresume,
            "wait_for_dfolder" => candidate.wait_for_dfolder = parsed_cfg.wait_for_dfolder,
            "wait_ext_drive" => candidate.wait_ext_drive = parsed_cfg.wait_ext_drive,
            "enable_filejoin" => candidate.enable_filejoin = parsed_cfg.enable_filejoin,
            "enable_tsjoin" => candidate.enable_tsjoin = parsed_cfg.enable_tsjoin,
            "auto_sort" => candidate.auto_sort = parsed_cfg.auto_sort.clone(),
            "unwanted_extensions" => {
                candidate.unwanted_extensions = parsed_cfg.unwanted_extensions.clone()
            }
            "unwanted_extensions_mode" => {
                candidate.unwanted_extensions_mode = parsed_cfg.unwanted_extensions_mode
            }
            "extension_allowlist" => candidate.extension_allowlist = parsed_cfg.extension_allowlist,
            "permissions" => candidate.permissions = parsed_cfg.permissions.clone(),
            "dupes_propercheck" => candidate.dupes_propercheck = parsed_cfg.dupes_propercheck,
            "warn_dupl_jobs" => candidate.warn_dupl_jobs = parsed_cfg.warn_dupl_jobs,
            "backup_for_duplicates" => {
                candidate.backup_for_duplicates = parsed_cfg.backup_for_duplicates
            }
            "enable_season_sorting" => {
                candidate.enable_season_sorting = parsed_cfg.enable_season_sorting
            }
            "ext_rename_ignore" => {
                candidate.ext_rename_ignore = parsed_cfg.ext_rename_ignore.clone()
            }
            "max_foldername_length" => {
                candidate.max_foldername_length = parsed_cfg.max_foldername_length
            }
            "ignore_unrar_dates" => candidate.ignore_unrar_dates = parsed_cfg.ignore_unrar_dates,
            "par2_file_threads" => candidate.par2_file_threads = parsed_cfg.par2_file_threads,
            "direct_unpack_threads" => {
                candidate.direct_unpack_threads = parsed_cfg.direct_unpack_threads
            }
            "no_penalties" => candidate.no_penalties = parsed_cfg.no_penalties,
            "ipv6_servers" => candidate.ipv6_servers = parsed_cfg.ipv6_servers,
            "outgoing_nntp_ip" => candidate.outgoing_nntp_ip = parsed_cfg.outgoing_nntp_ip.clone(),
            "fast_fail" => candidate.fast_fail = parsed_cfg.fast_fail,
            "req_completion_rate" => candidate.req_completion_rate = parsed_cfg.req_completion_rate,
            "direct_decode" => candidate.direct_decode = parsed_cfg.direct_decode,
            "par2_streaming_verify" => {
                candidate.par2_streaming_verify = parsed_cfg.par2_streaming_verify
            }
            "quota_resume" => candidate.quota_resume = parsed_cfg.quota_resume,
            "nomedia_marker" => candidate.nomedia_marker = parsed_cfg.nomedia_marker.clone(),
            "rss_odd_titles" => candidate.rss_odd_titles = parsed_cfg.rss_odd_titles.clone(),
            "auto_browser" => candidate.auto_browser = parsed_cfg.auto_browser,
            "ipv6_hosting" => candidate.ipv6_hosting = parsed_cfg.ipv6_hosting,
            "api_warnings" => candidate.api_warnings = parsed_cfg.api_warnings,
            "helpful_warnings" => candidate.helpful_warnings = parsed_cfg.helpful_warnings,
            "keep_awake" => candidate.keep_awake = parsed_cfg.keep_awake,
            "nice" => candidate.nice = parsed_cfg.nice,
            "ionice" => candidate.ionice = parsed_cfg.ionice.clone(),
            "disable_archive" => candidate.disable_archive = parsed_cfg.disable_archive,
            "tray_icon" => candidate.tray_icon = parsed_cfg.tray_icon,
            "folder_rename" => candidate.folder_rename = parsed_cfg.folder_rename,
            "start_paused" => candidate.start_paused = parsed_cfg.start_paused,
            "rss_filenames" => candidate.rss_filenames = parsed_cfg.rss_filenames,
            "max_url_retries" => candidate.max_url_retries = parsed_cfg.max_url_retries,
            "size_limit" => candidate.size_limit = parsed_cfg.size_limit,
            "replace_underscores" => candidate.replace_underscores = parsed_cfg.replace_underscores,
            "enable_all_par" => candidate.enable_all_par = parsed_cfg.enable_all_par,
            "new_nzb_on_failure" => candidate.new_nzb_on_failure = parsed_cfg.new_nzb_on_failure,
            "direct_write" => candidate.direct_write = parsed_cfg.direct_write,
            "replace_spaces" => candidate.replace_spaces = parsed_cfg.replace_spaces,
            "replace_dots" => candidate.replace_dots = parsed_cfg.replace_dots,
            "allow_incomplete_nzb" => {
                candidate.allow_incomplete_nzb = parsed_cfg.allow_incomplete_nzb
            }
            "fail_hopeless_jobs" => candidate.fail_hopeless_jobs = parsed_cfg.fail_hopeless_jobs,
            "sfv_check" => candidate.sfv_check = parsed_cfg.sfv_check,
            "script_can_fail" => candidate.script_can_fail = parsed_cfg.script_can_fail,
            "deobfuscate_final_filenames" => {
                candidate.deobfuscate_final_filenames = parsed_cfg.deobfuscate_final_filenames
            }
            "disconnect_on_empty_queue" => {
                candidate.disconnect_on_empty_queue = parsed_cfg.disconnect_on_empty_queue
            }
            "only_process_verified" => {
                candidate.only_process_verified = parsed_cfg.only_process_verified
            }
            "replace_illegal" => candidate.replace_illegal = parsed_cfg.replace_illegal,
            "direct_unpack" => candidate.direct_unpack = parsed_cfg.direct_unpack,
            "flat_unpack" => candidate.flat_unpack = parsed_cfg.flat_unpack,
            "recursive_unpack" => candidate.recursive_unpack = parsed_cfg.recursive_unpack,
            "pre_check" => candidate.pre_check = parsed_cfg.pre_check,
            "top_only" => candidate.top_only = parsed_cfg.top_only,
            "max_art_tries" => candidate.max_art_tries = parsed_cfg.max_art_tries,
            "history_retention" => {
                candidate.history_retention = parsed_cfg.history_retention.clone()
            }
            "quota_period" => candidate.quota_period = parsed_cfg.quota_period,
            "quota_size" => candidate.quota_size_bytes = parsed_cfg.quota_size_bytes,
            _ => continue,
        }
        applied += 1;
    }
    applied
}

fn parse_upload(
    live: &Config,
    text: &str,
) -> Result<(Config, MigrationReport, bool), (StatusCode, Value)> {
    let nzbget = nzbrush_core::migrate::is_nzbget_conf(text);
    let (mut cfg, mut report) =
        import_legacy_ini_with_context(text, preview_base_dir(live), None, None).map_err(|e| {
            let message = if nzbget {
                "Invalid NZBGet configuration".to_owned()
            } else {
                format!(
                    "Failed to parse INI: {}",
                    redact_urls_in_text(&e.to_string())
                )
            };
            (
                StatusCode::BAD_REQUEST,
                json!({"status":false,"error":message}),
            )
        })?;
    if nzbget {
        nzbrush_engine::rss::validate_imported_feeds(&mut cfg, &mut report);
        cfg.categories
            .retain(|c| report.imported_categories.contains(&c.name));
        for cat in &mut cfg.categories {
            // Never carry an old machine's destination into the WebUI instance.
            cat.dir = live
                .categories
                .iter()
                .find(|c| c.name.eq_ignore_ascii_case(&cat.name))
                .map(|c| c.dir.clone())
                .unwrap_or_default();
        }
    }
    Ok((cfg, report, nzbget))
}

/// Dry-run preview of a SABnzbd or NZBGet migration.
/// Purely in-memory: performs zero disk writes, zero mutations, and redacts all secrets.
pub(super) fn handle_migrate_preview(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
    uploaded: Option<&(String, Vec<u8>)>,
) -> (StatusCode, Value) {
    let ini_text = match extract_ini_text(params, uploaded) {
        Ok(s) => s,
        Err(resp) => return resp,
    };

    let live_cfg = engine.config_snapshot();
    let (parsed, report, nzbget) = match parse_upload(&live_cfg, &ini_text) {
        Ok(v) => v,
        Err(response) => return response,
    };
    let secrets = collect_ini_secrets(&parsed, &ini_text);
    let mut warnings = scrub_warnings(&report.warnings, &secrets);

    let servers: Vec<Value> = parsed
        .servers
        .iter()
        .map(|s| {
            let exists = live_cfg.servers.iter().any(|e| e.name == s.name);
            json!({
                "name": s.name,
                "host": s.host,
                "port": s.port,
                "connections": s.connections,
                "ssl": s.ssl,
                "priority": s.priority,
                "enabled": s.enabled,
                "has_password": !s.password.is_empty(),
                "exists": exists,
            })
        })
        .collect();

    let categories: Vec<Value> = imported_categories(&parsed, &report)
        .iter()
        .map(|c| {
            let exists = live_cfg
                .categories
                .iter()
                .any(|e| e.name.eq_ignore_ascii_case(&c.name));
            json!({
                "name": c.name,
                "dir": c.dir,
                "priority": c.priority.map(|p| p.as_i32()),
                "pp": c.pp.map(|p| p.as_i32()),
                "exists": exists,
            })
        })
        .collect();

    let sorting: Vec<Value> = parsed
        .sorting
        .iter()
        .map(|r| {
            let exists = live_cfg
                .sorting
                .iter()
                .any(|e| e.name.eq_ignore_ascii_case(&r.name));
            json!({
                "name": r.name,
                "sort_type": r.sort_type,
                "is_active": r.enabled,
                "exists": exists,
            })
        })
        .collect();

    let imported_key_set: HashSet<String> = report.imported_keys.iter().cloned().collect();
    let switches = build_switch_plan(&live_cfg, &parsed, &imported_key_set, &mut warnings);

    (
        StatusCode::OK,
        json!({
            "status": true,
            "format": if nzbget { "nzbget" } else { "sabnzbd" },
            "rss_feeds": parsed.rss_feeds.len(),
            "schedules": parsed.schedules.len(),
            "servers": servers,
            "categories": categories,
            "sorting": sorting,
            "switches": switches,
            "warnings": warnings,
        }),
    )
}

#[derive(Default)]
struct MigrateApplyOutcome {
    imported_rss: usize,
    imported_schedules: usize,
    skipped_rss: usize,
    skipped_schedules: usize,
    imported_servers: usize,
    imported_categories: usize,
    imported_sorting: usize,
    imported_switches: usize,
    skipped_servers: usize,
    skipped_categories: usize,
    skipped_sorting: usize,
    synced_servers: Vec<ServerConfig>,
}

/// Selectively apply a SABnzbd or NZBGet migration onto live configuration atomically,
/// preserving existing credentials/host/port/url_base/directories/indexers, and syncing
/// imported servers live into `engine.pool`.
pub(super) fn handle_migrate_apply(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
    uploaded: Option<&(String, Vec<u8>)>,
) -> (StatusCode, Value) {
    let ini_text = match extract_ini_text(params, uploaded) {
        Ok(s) => s,
        Err(resp) => return resp,
    };

    let import_servers = parse_bool_param(params.get("import_servers"), true);
    let import_categories = parse_bool_param(params.get("import_categories"), true);
    let import_sorting = parse_bool_param(params.get("import_sorting"), true);
    let import_switches = parse_bool_param(params.get("import_switches"), false);
    let overwrite_existing = parse_bool_param(params.get("overwrite_existing"), false);

    let live_cfg = engine.config_snapshot();
    let (parsed, report, nzbget) = match parse_upload(&live_cfg, &ini_text) {
        Ok(v) => v,
        Err(response) => return response,
    };
    let secrets = collect_ini_secrets(&parsed, &ini_text);
    let mut warnings = scrub_warnings(&report.warnings, &secrets);
    let parsed_cats = imported_categories(&parsed, &report);
    let imported_key_set: HashSet<String> = report.imported_keys.iter().cloned().collect();

    let outcome = engine.try_update_config_with::<_, NzbError, _>(|candidate| {
        let mut out = MigrateApplyOutcome::default();
        // Never import automation implicitly or activate side effects during migration.
        if parse_bool_param(params.get("import_rss"), false) {
            for feed in &parsed.rss_feeds {
                let mut incoming = feed.clone();
                incoming.enabled = false;
                if let Some(existing) = candidate
                    .rss_feeds
                    .iter_mut()
                    .find(|f| f.name.eq_ignore_ascii_case(&incoming.name))
                {
                    if !overwrite_existing {
                        out.skipped_rss += 1;
                        continue;
                    }
                    *existing = incoming;
                } else {
                    candidate.rss_feeds.push(incoming);
                }
                out.imported_rss += 1;
            }
        }
        if parse_bool_param(params.get("import_schedules"), false) {
            for schedule in &parsed.schedules {
                let mut incoming = schedule.clone();
                incoming.enabled = false;
                if let Some(existing) = candidate.schedules.iter_mut().find(|s| s.id == incoming.id)
                {
                    if !overwrite_existing {
                        out.skipped_schedules += 1;
                        continue;
                    }
                    *existing = incoming;
                } else {
                    candidate.schedules.push(incoming);
                }
                out.imported_schedules += 1;
            }
        }

        if import_servers {
            for srv in &parsed.servers {
                if let Some(pos) = candidate.servers.iter().position(|e| e.name == srv.name) {
                    if overwrite_existing {
                        candidate.servers[pos] = srv.clone();
                        out.imported_servers += 1;
                        out.synced_servers.push(srv.clone());
                    } else {
                        out.skipped_servers += 1;
                    }
                } else {
                    candidate.servers.push(srv.clone());
                    out.imported_servers += 1;
                    out.synced_servers.push(srv.clone());
                }
            }
        }

        if import_categories {
            for cat in parsed_cats {
                if let Some(pos) = candidate
                    .categories
                    .iter()
                    .position(|e| e.name.eq_ignore_ascii_case(&cat.name))
                {
                    if overwrite_existing {
                        let mut incoming = cat.clone();
                        if nzbget {
                            incoming.dir.clone_from(&candidate.categories[pos].dir);
                        }
                        candidate.categories[pos] = incoming;
                        out.imported_categories += 1;
                    } else {
                        out.skipped_categories += 1;
                    }
                } else {
                    candidate.categories.push(cat.clone());
                    out.imported_categories += 1;
                }
            }
        }

        if import_sorting {
            for rule in &parsed.sorting {
                if let Some(pos) = candidate
                    .sorting
                    .iter()
                    .position(|e| e.name.eq_ignore_ascii_case(&rule.name))
                {
                    if overwrite_existing {
                        candidate.sorting[pos] = rule.clone();
                        out.imported_sorting += 1;
                    } else {
                        out.skipped_sorting += 1;
                    }
                } else {
                    candidate.sorting.push(rule.clone());
                    out.imported_sorting += 1;
                }
            }
        }

        if import_switches {
            let switch_plan =
                build_switch_plan(candidate, &parsed, &imported_key_set, &mut warnings);
            out.imported_switches = apply_switch_plan(candidate, &parsed, &switch_plan);
            nzbrush_core::policy::extensions::ExtensionPolicy::new(candidate)?;
        }

        Ok(out)
    });

    let outcome = match outcome {
        Ok(o) => o,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({
                    "status": false,
                    "error": scrub_secrets_in_text(&e.to_string(), &secrets),
                }),
            );
        }
    };

    if import_switches && imported_key_set.contains("api_logging") {
        engine.apply_logging_config();
    }
    for srv in outcome.synced_servers {
        engine.sync_configured_server(&srv.name);
    }

    (
        StatusCode::OK,
        json!({
            "status": true,
            "restart_required": !engine.pending_restart_fields().is_empty(),
            "imported": {
                "rss_feeds": outcome.imported_rss,
                "schedules": outcome.imported_schedules,
                "servers": outcome.imported_servers,
                "categories": outcome.imported_categories,
                "sorting": outcome.imported_sorting,
                "switches": outcome.imported_switches,
            },
            "skipped": {
                "rss_feeds": outcome.skipped_rss,
                "schedules": outcome.skipped_schedules,
                "servers": outcome.skipped_servers,
                "categories": outcome.skipped_categories,
                "sorting": outcome.skipped_sorting,
            },
            "warnings": warnings,
        }),
    )
}
