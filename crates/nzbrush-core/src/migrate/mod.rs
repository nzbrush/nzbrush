mod nzbget;
pub use nzbget::{is_nzbget_conf, parse_nzbget_rule};
mod pickle;
mod queue;
#[cfg(test)]
mod tests;

pub use queue::{
    import_legacy_history_json, import_legacy_queue_json, import_legacy_queue_json_detailed,
};

use crate::config::{
    CategoryConfig, Config, HistoryRetention, NotificationChannel, NotificationChannelKind,
    NotifyEvent, PostProcessLevel, Priority, QuotaPeriod, RssFeedConfig, RssFilterAction,
    RssFilterRule, ScheduleAction, ScheduleItem, ServerConfig, SmtpTlsMode, SortType, SortingRule,
    TlsVerifyLevel,
};
use crate::error::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Redacted validation & migration report for legacy INI import.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationReport {
    pub imported_servers: Vec<String>,
    pub imported_categories: Vec<String>,
    pub imported_rss_feeds: Vec<String>,
    pub imported_schedules: usize,
    pub imported_notifications: Vec<String>,
    pub imported_keys: Vec<String>,
    pub redacted_secrets_count: usize,
    pub warnings: Vec<String>,
}

/// Import a legacy nested INI configuration text into a NZBrush `Config`.
/// Covers `[misc]`, `[servers]`, `[categories]`, `[rss]`, `[schedules]`, notifications
/// (`[email]`/`[apprise]`/`[nscript]`/`[ncenter]`), proxy, paths, and API keys.
/// Secrets are never emitted in the returned `MigrationReport`.
pub fn import_legacy_ini(ini_text: &str, base_dir: PathBuf) -> Result<(Config, MigrationReport)> {
    import_legacy_ini_with_context(ini_text, base_dir, None, None)
}

/// Import a legacy nested INI configuration with optional migration context (`ini_path` and
/// `legacy_download_dir`) so legacy script environment variable prefixes can be derived
/// dynamically from the migration inputs without hardcoding any third-party tool names.
pub fn import_legacy_ini_with_context(
    ini_text: &str,
    base_dir: PathBuf,
    ini_path: Option<&Path>,
    legacy_download_dir: Option<&Path>,
) -> Result<(Config, MigrationReport)> {
    let mut cfg = Config::with_base_dir(&base_dir);
    let mut report = MigrationReport {
        imported_servers: Vec::new(),
        imported_categories: Vec::new(),
        imported_rss_feeds: Vec::new(),
        imported_schedules: 0,
        imported_notifications: Vec::new(),
        imported_keys: Vec::new(),
        redacted_secrets_count: 0,
        warnings: Vec::new(),
    };

    if is_nzbget_conf(ini_text) {
        nzbget::apply(ini_text, &mut cfg, &mut report)?;
        return Ok((cfg, report));
    }

    // Parse simple nested INI format (`[section]`, `[[subsection]]`)
    let mut section = String::new();
    let mut subsection = String::new();
    let mut misc: HashMap<String, String> = HashMap::new();
    let mut servers: HashMap<String, HashMap<String, String>> = HashMap::new();
    let mut categories: HashMap<String, HashMap<String, String>> = HashMap::new();
    let mut sorters: HashMap<String, HashMap<String, String>> = HashMap::new();
    let mut rss_feeds: HashMap<String, HashMap<String, String>> = HashMap::new();
    let mut rss_filters: HashMap<String, Vec<String>> = HashMap::new();
    let mut apprise: HashMap<String, String> = HashMap::new();
    let mut nscript: HashMap<String, String> = HashMap::new();
    let mut ncenter: HashMap<String, String> = HashMap::new();
    let mut schedule_lines: Vec<String> = Vec::new();

    for raw_line in ini_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with("[[") && line.ends_with("]]") {
            subsection = line[2..line.len() - 2].trim().to_string();
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            subsection.clear();
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let raw_val = v.trim();
            let val = raw_val.trim_matches('"').to_string();
            match section.as_str() {
                "misc" => {
                    if matches!(key.as_str(), "schedules" | "schedlines") {
                        for item in split_ini_list(raw_val) {
                            schedule_lines.push(item);
                        }
                    } else if matches!(key.as_str(), "cleanup_list" | "quick_check_ext_ignore") {
                        // CSV needs its outer quotes to distinguish a single filename containing a comma.
                        misc.insert(key, raw_val.to_owned());
                    } else {
                        misc.insert(key, val);
                    }
                }
                "servers" if !subsection.is_empty() => {
                    servers
                        .entry(subsection.clone())
                        .or_default()
                        .insert(key, val);
                }
                "categories" if !subsection.is_empty() => {
                    categories
                        .entry(subsection.clone())
                        .or_default()
                        .insert(key, val);
                }
                "sorters" | "sorting" if !subsection.is_empty() => {
                    sorters
                        .entry(subsection.clone())
                        .or_default()
                        .insert(key, val);
                }
                "rss" if !subsection.is_empty() => {
                    if key.starts_with("filter") {
                        rss_filters.entry(subsection.clone()).or_default().push(val);
                    } else {
                        rss_feeds
                            .entry(subsection.clone())
                            .or_default()
                            .insert(key, val);
                    }
                }
                "schedules" => {
                    if !val.is_empty() {
                        schedule_lines.push(val);
                    }
                }
                "apprise" => {
                    apprise.insert(key, val);
                }
                "nscript" => {
                    nscript.insert(key, val);
                }
                "ncenter" => {
                    ncenter.insert(key, val);
                }
                _ => {}
            }
        }
    }

    // The 5.2 UI also calls the retention selector history_retention_option.
    // Only import self-contained policies. A bare selector like days-archive
    // has no count and must never become a delete policy.
    if !misc.contains_key("history_retention") {
        if let Some(option) = misc.remove("history_retention_option") {
            misc.insert("history_retention".into(), option);
        }
    }
    // Flag legacy exceptions that cannot be migrated without widening trust.
    for (key, exception, reason) in [
        ("allow_old_ssl_tls", true, "NNTP requires TLS 1.2 or newer"),
        (
            "enable_https_verification",
            false,
            "HTTPS verification stays enabled. Add a trusted CA certificate instead",
        ),
        (
            "x_frame_options",
            false,
            "Embedding stays restricted. Configure trusted origins or explicitly disable x_frame_options locally",
        ),
        (
            "verify_xff_header",
            false,
            "Review forwarded client IP handling and trusted proxies locally",
        ),
        (
            "overwrite_files",
            true,
            "To allow file replacement, explicitly select Overwrite in the publish settings",
        ),
    ] {
        if misc.get(key).and_then(|raw| parse_ini_bool_checked(raw)) == Some(exception) {
            report
                .warnings
                .push(format!("{key} not imported. {reason}."));
        }
    }
    // Apply [misc]
    enum MiscOutcome {
        Applied,
        Skipped,
        Warning(String),
    }
    type MiscSetter = fn(&str, &mut Config) -> MiscOutcome;
    macro_rules! parsed_setting {
        ($key:literal, $field:ident, $parse:expr) => {
            (
                $key,
                stringify!($field),
                true,
                (|v: &str, c: &mut Config| {
                    let Some(parsed) = ($parse)(v.trim()) else {
                        return MiscOutcome::Warning(concat!("Invalid ", $key).into());
                    };
                    c.$field = parsed;
                    MiscOutcome::Applied
                }) as MiscSetter,
            )
        };
    }
    macro_rules! bool_setting {
        ($key:literal, $field:ident) => {
            (
                $key,
                stringify!($field),
                true,
                (|v: &str, c: &mut Config| {
                    let Some(value) = parse_ini_bool_checked(v) else {
                        return MiscOutcome::Warning(concat!("Invalid ", $key).into());
                    };
                    c.$field = value;
                    MiscOutcome::Applied
                }) as MiscSetter,
            )
        };
    }
    macro_rules! size_setting {
        ($key:literal, $field:ident) => {
            (
                $key,
                stringify!($field),
                true,
                (|v: &str, c: &mut Config| {
                    if let Some(bytes) = parse_size_or_bps_strict(v) {
                        c.$field = bytes;
                        MiscOutcome::Applied
                    } else {
                        MiscOutcome::Warning(format!("Invalid {}; keeping existing value", $key))
                    }
                }) as MiscSetter,
            )
        };
    }
    for (ini_key, report_key, require_non_empty, setter) in [
        (
            "download_dir",
            "download_dir",
            true,
            (|v, c| {
                c.download_dir = PathBuf::from(v);
                MiscOutcome::Applied
            }) as MiscSetter,
        ),
        ("complete_dir", "complete_dir", true, |v, c| {
            c.complete_dir = PathBuf::from(v);
            MiscOutcome::Applied
        }),
        ("dirscan_dir", "watch_dir", true, |v, c| {
            c.watch_dir = Some(PathBuf::from(v));
            MiscOutcome::Applied
        }),
        ("script_dir", "script_dir", true, |v, c| {
            c.script_dir = Some(PathBuf::from(v));
            MiscOutcome::Applied
        }),
        ("url_base", "url_base", false, |v, c| {
            c.url_base = v.to_string();
            MiscOutcome::Applied
        }),
        ("port", "port", false, |v, c| {
            if let Ok(p) = v.parse::<u16>() {
                c.port = p;
                MiscOutcome::Applied
            } else {
                MiscOutcome::Skipped
            }
        }),
        bool_setting!("preserve_paused_state", preserve_paused_state),
        bool_setting!("pause_on_post_processing", pause_on_post_processing),
        bool_setting!("queue_complete_pers", queue_complete_pers),
        bool_setting!("enable_par_cleanup", enable_par_cleanup),
        bool_setting!("process_unpacked_par2", process_unpacked_par2),
        bool_setting!("enable_unrar", enable_unrar),
        bool_setting!("enable_7zip", enable_7zip),
        bool_setting!("enable_tar", enable_tar),
        bool_setting!("fulldisk_autoresume", fulldisk_autoresume),
        bool_setting!("wait_for_dfolder", wait_for_dfolder),
        ("wait_ext_drive", "wait_ext_drive", true, |v, c| {
            if let Some(x) = v
                .trim()
                .parse::<u32>()
                .ok()
                .filter(|n| (1..=60).contains(n))
            {
                c.wait_ext_drive = x;
                MiscOutcome::Applied
            } else {
                MiscOutcome::Warning("Invalid wait_ext_drive".into())
            }
        }),
        bool_setting!("enable_filejoin", enable_filejoin),
        bool_setting!("enable_tsjoin", enable_tsjoin),
        ("auto_sort", "auto_sort", false, |v, c| {
            if !crate::config::valid_auto_sort(v.trim()) {
                return MiscOutcome::Warning("Invalid auto_sort".into());
            }
            c.auto_sort = v.trim().into();
            MiscOutcome::Applied
        }),
        (
            "action_on_unwanted_extensions",
            "unwanted_extensions_mode",
            true,
            |v, c| {
                use crate::config::UnwantedExtAction;
                c.unwanted_extensions_mode = match v {
                    "0" => UnwantedExtAction::Off,
                    "1" => UnwantedExtAction::Pause,
                    "2" => UnwantedExtAction::Fail,
                    _ => {
                        return MiscOutcome::Warning("Invalid action_on_unwanted_extensions".into())
                    }
                };
                MiscOutcome::Applied
            },
        ),
        (
            "unwanted_extensions",
            "unwanted_extensions",
            false,
            |v, c| {
                c.unwanted_extensions = split_ini_list(v);
                MiscOutcome::Applied
            },
        ),
        bool_setting!("unwanted_extensions_mode", extension_allowlist),
        ("permissions", "permissions", false, |v, c| {
            if !v.is_empty() && crate::config::parse_publish_permissions(v).is_none() {
                return MiscOutcome::Warning("Invalid permissions".into());
            }
            c.permissions = v.into();
            MiscOutcome::Applied
        }),
        bool_setting!("dupes_propercheck", dupes_propercheck),
        bool_setting!("warn_dupl_jobs", warn_dupl_jobs),
        bool_setting!("backup_for_duplicates", backup_for_duplicates),
        bool_setting!("enable_season_sorting", enable_season_sorting),
        ("ext_rename_ignore", "ext_rename_ignore", false, |v, c| {
            c.ext_rename_ignore = split_ini_list(v);
            MiscOutcome::Applied
        }),
        (
            "max_foldername_length",
            "max_foldername_length",
            true,
            |v, c| {
                if let Some(x) = v
                    .trim()
                    .parse::<usize>()
                    .ok()
                    .filter(|n| (1..=245).contains(n))
                {
                    c.max_foldername_length = x;
                    MiscOutcome::Applied
                } else {
                    MiscOutcome::Warning("Invalid max_foldername_length".into())
                }
            },
        ),
        bool_setting!("ignore_unrar_dates", ignore_unrar_dates),
        ("par2_file_threads", "par2_file_threads", true, |v, c| {
            if let Some(x) = v
                .trim()
                .parse::<usize>()
                .ok()
                .filter(|n| (0..=64).contains(n))
            {
                c.par2_file_threads = x;
                MiscOutcome::Applied
            } else {
                MiscOutcome::Warning("Invalid par2_file_threads".into())
            }
        }),
        (
            "direct_unpack_threads",
            "direct_unpack_threads",
            true,
            |v, c| {
                if let Some(x) = v
                    .trim()
                    .parse::<usize>()
                    .ok()
                    .filter(|n| (0..=4).contains(n))
                {
                    c.direct_unpack_threads = x;
                    MiscOutcome::Applied
                } else {
                    MiscOutcome::Warning("Invalid direct_unpack_threads".into())
                }
            },
        ),
        bool_setting!("no_penalties", no_penalties),
        bool_setting!("ipv6_servers", ipv6_servers),
        ("outgoing_nntp_ip", "outgoing_nntp_ip", false, |v, c| {
            if !v.is_empty() && v.parse::<std::net::IpAddr>().is_err() {
                return MiscOutcome::Warning("Invalid outgoing_nntp_ip".into());
            }
            c.outgoing_nntp_ip = v.into();
            MiscOutcome::Applied
        }),
        bool_setting!("fast_fail", fast_fail),
        (
            "req_completion_rate",
            "req_completion_rate",
            true,
            |v, c| {
                if let Some(n) = crate::config::parse_completion_rate(v) {
                    c.req_completion_rate = n;
                    MiscOutcome::Applied
                } else {
                    MiscOutcome::Warning("Invalid req_completion_rate".into())
                }
            },
        ),
        bool_setting!("direct_decode", direct_decode),
        bool_setting!("par2_quick_verify", par2_streaming_verify),
        bool_setting!("quota_resume", quota_resume),
        ("nomedia_marker", "nomedia_marker", false, |v, c| {
            if !crate::config::valid_media_marker(v) {
                return MiscOutcome::Warning("Invalid nomedia_marker".into());
            }
            c.nomedia_marker = v.into();
            MiscOutcome::Applied
        }),
        ("rss_odd_titles", "rss_odd_titles", false, |v, c| {
            let Some(hosts) = crate::config::rss_filename_hosts(&split_ini_list(v).join(","))
            else {
                return MiscOutcome::Warning("Expected RSS hostnames only".into());
            };
            c.rss_odd_titles = hosts;
            MiscOutcome::Applied
        }),
        bool_setting!("auto_browser", auto_browser),
        bool_setting!("ipv6_hosting", ipv6_hosting),
        bool_setting!("api_warnings", api_warnings),
        ("api_logging", "api_logging", true, |v, c| {
            let Some(enabled) = parse_ini_bool_checked(v) else {
                return MiscOutcome::Warning("Invalid api_logging".into());
            };
            c.logging.api_logging = enabled;
            MiscOutcome::Applied
        }),
        ("cleanup_list", "cleanup_list", false, |v, c| {
            let Some(patterns) = checked_ini_list(v) else {
                return MiscOutcome::Warning("Invalid cleanup_list".into());
            };
            if patterns
                .iter()
                .any(|s| s.contains("://") || s.chars().any(char::is_control))
            {
                return MiscOutcome::Warning("Invalid cleanup_list".into());
            }
            c.cleanup_list = patterns;
            MiscOutcome::Applied
        }),
        (
            "quick_check_ext_ignore",
            "quick_check_ext_ignore",
            false,
            |v, c| {
                let Some(mut exts) = checked_ini_list(v) else {
                    return MiscOutcome::Warning("Invalid quick_check_ext_ignore".into());
                };
                for ext in &mut exts {
                    *ext = ext.trim_start_matches('.').to_ascii_lowercase();
                    if ext.is_empty()
                        || ext.contains(['/', '\\', ':', '?', '='])
                        || ext.chars().any(char::is_control)
                    {
                        return MiscOutcome::Warning("Invalid quick_check_ext_ignore".into());
                    }
                }
                c.quick_check_ext_ignore = exts;
                MiscOutcome::Applied
            },
        ),
        bool_setting!("helpful_warnings", helpful_warnings),
        bool_setting!("keep_awake", keep_awake),
        ("nice", "nice", true, |v, c| {
            if let Some(n) = v.trim().parse::<u8>().ok().filter(|x| *x <= 19) {
                c.nice = n;
                MiscOutcome::Applied
            } else {
                MiscOutcome::Warning("Invalid nice".into())
            }
        }),
        ("ionice", "ionice", true, |v, c| {
            let input = v.trim().to_ascii_lowercase();
            let value = match input.as_str() {
                "-c3" | "-c 3" => "idle",
                s => s
                    .strip_prefix("-c2 -n")
                    .or_else(|| s.strip_prefix("-c 2 -n"))
                    .unwrap_or(s)
                    .trim(),
            };
            if crate::config::valid_ionice(value) {
                c.ionice = value.to_owned();
                MiscOutcome::Applied
            } else {
                MiscOutcome::Warning("Invalid ionice".into())
            }
        }),
        bool_setting!("disable_archive", disable_archive),
        bool_setting!("tray_icon", tray_icon),
        bool_setting!("folder_rename", folder_rename),
        bool_setting!("start_paused", start_paused),
        bool_setting!("rss_filenames", rss_filenames),
        bool_setting!("replace_underscores", replace_underscores),
        bool_setting!("enable_all_par", enable_all_par),
        bool_setting!("new_nzb_on_failure", new_nzb_on_failure),
        bool_setting!("direct_write", direct_write),
        bool_setting!("replace_spaces", replace_spaces),
        bool_setting!("replace_dots", replace_dots),
        bool_setting!("fail_hopeless_jobs", fail_hopeless_jobs),
        bool_setting!("sfv_check", sfv_check),
        bool_setting!("script_can_fail", script_can_fail),
        bool_setting!("deobfuscate_final_filenames", deobfuscate_final_filenames),
        bool_setting!("auto_disconnect", disconnect_on_empty_queue),
        bool_setting!("safe_postproc", only_process_verified),
        bool_setting!("sanitize_safe", replace_illegal),
        size_setting!("download_free", min_free_space_bytes),
        size_setting!("complete_free", complete_free),
        size_setting!("size_limit", size_limit),
        ("max_url_retries", "max_url_retries", true, |v, c| {
            if let Ok(n) = v.trim().parse() {
                c.max_url_retries = n;
                MiscOutcome::Applied
            } else {
                MiscOutcome::Skipped
            }
        }),
        bool_setting!("direct_unpack", direct_unpack),
        bool_setting!("flat_unpack", flat_unpack),
        bool_setting!("enable_recursive", recursive_unpack),
        bool_setting!("recursive_unpack", recursive_unpack),
        bool_setting!("pre_check", pre_check),
        bool_setting!("top_only", top_only),
        parsed_setting!("no_dupes", no_dupes, parse_dup_action),
        parsed_setting!("no_smart_dupes", no_smart_dupes, parse_dup_action),
        parsed_setting!("no_series_dupes", no_series_dupes, parse_dup_action),
        parsed_setting!("pause_on_pwrar", pause_on_pwrar, |v| {
            use crate::config::EncryptedArchivePolicy;
            match v {
                "0" => Some(EncryptedArchivePolicy::Ignore),
                "1" => Some(EncryptedArchivePolicy::Pause),
                "2" => Some(EncryptedArchivePolicy::Abort),
                _ => None,
            }
        }),
        parsed_setting!("ignore_samples", ignore_samples, |v| match v {
            "0" => Some(0),
            "1" => Some(1),
            "2" => Some(2),
            _ => None,
        }),
        parsed_setting!("propagation_delay", propagation_delay_mins, parse_minutes),
        parsed_setting!("dirscan_speed", watch_dir_scan_secs, |v: &str| {
            v.parse::<u32>().ok().filter(|n| *n > 0).map(u64::from)
        }),
        parsed_setting!("par2_threads", par2_threads, |v: &str| {
            v.parse::<usize>().ok().filter(|n| *n <= 64)
        }),
        ("max_art_tries", "max_art_tries", false, |v, c| {
            if let Ok(n) = v.trim().parse::<u32>() {
                c.max_art_tries = n.max(1);
                MiscOutcome::Applied
            } else {
                MiscOutcome::Skipped
            }
        }),
        ("history_retention", "history_retention", false, |v, c| {
            if let Some(policy) = parse_legacy_history_retention(v) {
                c.history_retention = policy.to_string();
                MiscOutcome::Applied
            } else {
                MiscOutcome::Warning(
                    "Invalid history_retention value; keeping existing setting".into(),
                )
            }
        }),
        ("quota_period", "quota_period", false, |v, c| {
            if let Some(period) = parse_legacy_quota_period(v) {
                c.quota_period = period;
                MiscOutcome::Applied
            } else {
                MiscOutcome::Warning("Invalid quota_period value; keeping existing setting".into())
            }
        }),
        ("quota_day", "quota_day", false, |v, c| {
            if c.quota_period.reset_at(v).is_none() {
                return MiscOutcome::Warning("Invalid quota_day".into());
            }
            c.quota_day = v.trim().to_owned();
            MiscOutcome::Applied
        }),
        ("quota_size", "quota_size", true, |v, c| {
            if let Some(bytes) = parse_size_or_bps_strict(v) {
                c.quota_size_bytes = bytes;
                MiscOutcome::Applied
            } else {
                MiscOutcome::Warning("Invalid quota_size value; keeping existing setting".into())
            }
        }),
        ("quota_size_bytes", "quota_size", true, |v, c| {
            if let Some(bytes) = parse_size_or_bps_strict(v) {
                c.quota_size_bytes = bytes;
                MiscOutcome::Applied
            } else {
                MiscOutcome::Warning(
                    "Invalid quota_size_bytes value; keeping existing setting".into(),
                )
            }
        }),
        bool_setting!("allow_incomplete_nzb", allow_incomplete_nzb),
        ("rss_rate", "rss_rate_mins", false, |v, c| {
            if let Ok(r) = v.parse::<u64>() {
                c.rss_rate_mins = r.max(1);
                MiscOutcome::Applied
            } else {
                MiscOutcome::Skipped
            }
        }),
        ("bandwidth_max", "bandwidth_max_bps", true, |v, c| {
            if let Some(bps) = parse_size_or_bps_strict(v) {
                c.bandwidth_max_bps = bps;
                MiscOutcome::Applied
            } else {
                MiscOutcome::Warning("Invalid bandwidth_max value; keeping existing setting".into())
            }
        }),
        ("bandwidth_perc", "speedlimit_percent", false, |v, c| {
            let Ok(raw_pct) = v.parse::<u8>() else {
                return MiscOutcome::Skipped;
            };
            let pct = raw_pct.min(100);
            c.speedlimit_percent = Some(pct);
            if c.bandwidth_max_bps > 0 && pct > 0 {
                c.bandwidth_limit_bps = ((c.bandwidth_max_bps as u128 * pct as u128) / 100) as u64;
            }
            MiscOutcome::Applied
        }),
        (
            "script_env_prefixes",
            "script_env_prefixes",
            true,
            |v, c| {
                let explicit: Vec<String> = v
                    .split(',')
                    .filter_map(normalize_script_env_prefix)
                    .collect();
                if !explicit.is_empty() {
                    apply_legacy_script_env_prefixes(c, &explicit);
                    MiscOutcome::Applied
                } else {
                    MiscOutcome::Skipped
                }
            },
        ),
    ] {
        if let Some(v) = misc
            .get(ini_key)
            .filter(|s| !require_non_empty || !s.trim().is_empty())
        {
            match setter(v, &mut cfg) {
                MiscOutcome::Applied => {
                    if !report.imported_keys.iter().any(|k| k == report_key) {
                        report.imported_keys.push(report_key.into());
                    }
                }
                MiscOutcome::Skipped => {}
                MiscOutcome::Warning(msg) => {
                    report.warnings.push(msg);
                }
            }
        }
    }
    crate::policy::extensions::ExtensionPolicy::new(&cfg)?;
    for (ini_key, setter) in [
        (
            "api_key",
            (|v: &str, c: &mut Config| c.api_key = v.to_string()) as fn(&str, &mut Config),
        ),
        ("nzb_key", |v, c| c.nzb_key = v.to_string()),
        ("socks5_proxy_url", |v, c| {
            c.proxy.socks5_url = Some(v.to_string())
        }),
    ] {
        if let Some(v) = misc.get(ini_key).filter(|s| !s.is_empty()) {
            setter(v, &mut cfg);
            report.redacted_secrets_count += 1;
            report.imported_keys.push(format!("{ini_key} (redacted)"));
        }
    }
    if let Some(v) = nscript
        .get("nscript_parameters")
        .or_else(|| ncenter.get("nscript_parameters"))
        .or_else(|| misc.get("nscript_parameters"))
        .filter(|s| !s.is_empty())
    {
        cfg.nscript_parameters = v.clone();
        report.imported_keys.push("nscript_parameters".into());
    }

    let mut push_notification =
        |name: &str, kind: NotificationChannelKind, events: Vec<NotifyEvent>| {
            cfg.notifications.push(NotificationChannel {
                name: name.into(),
                enabled: true,
                kind,
                events,
                categories: vec![],
            });
            report.imported_notifications.push(name.into());
        };

    // Apply email notification settings from [misc]
    if misc.get("email_endjob").is_some_and(|v| v != "0")
        || misc.get("email_server").is_some_and(|s| !s.is_empty())
    {
        if let Some(srv) = misc.get("email_server").filter(|s| !s.is_empty()) {
            let (host, port) = srv
                .rsplit_once(':')
                .and_then(|(h, p)| p.parse::<u16>().ok().map(|pn| (h.to_string(), pn)))
                .unwrap_or_else(|| (srv.clone(), 587));
            let pw = misc.get("email_pwd").cloned().unwrap_or_default();
            if !pw.is_empty() {
                report.redacted_secrets_count += 1;
            }
            let to = misc
                .get("email_to")
                .map(|s| split_comma_trimmed(s))
                .unwrap_or_default();
            let tls_mode = match port {
                465 => SmtpTlsMode::ImplicitTls,
                587 => SmtpTlsMode::StartTls,
                _ => SmtpTlsMode::Plain,
            };
            push_notification(
                "email",
                NotificationChannelKind::Smtp {
                    host,
                    port,
                    username: misc.get("email_account").cloned().unwrap_or_default(),
                    password: pw,
                    from: misc.get("email_from").cloned().unwrap_or_default(),
                    to,
                    template: None,
                    tls_mode,
                    custom_ca_pem: None,
                },
                vec![NotifyEvent::Complete, NotifyEvent::Failed],
            );
        }
    }

    // Apply [apprise], [nscript], [ncenter]
    if ini_bool(&apprise, "apprise_enable", false) {
        let urls = apprise
            .get("apprise_urls")
            .map(|s| split_comma_trimmed(s))
            .unwrap_or_default();
        if !urls.is_empty() {
            report.redacted_secrets_count += urls.len();
            push_notification("apprise", NotificationChannelKind::Apprise { urls }, vec![]);
        }
    }
    if ini_bool(&nscript, "nscript_enable", false) {
        if let Some(sc) = nscript
            .get("nscript_script")
            .filter(|s| !s.is_empty() && *s != "None")
        {
            push_notification(
                "nscript",
                NotificationChannelKind::Script {
                    script_name: sc.clone(),
                },
                vec![],
            );
        }
    }
    if ini_bool(&ncenter, "ncenter_enable", false) {
        push_notification("desktop", NotificationChannelKind::Desktop, vec![]);
    }

    // Apply [servers]
    for sname in sorted_keys(&servers) {
        let map = &servers[&sname];
        let mut sc = ServerConfig {
            name: sname.clone(),
            display_name: map
                .get("displayname")
                .cloned()
                .unwrap_or_else(|| sname.clone()),
            host: map.get("host").cloned().unwrap_or_default(),
            port: ini_parsed(map, "port", 119),
            username: map.get("username").cloned().unwrap_or_default(),
            password: map.get("password").cloned().unwrap_or_default(),
            connections: ini_parsed(map, "connections", 4),
            timeout_secs: ini_parsed(map, "timeout", 60),
            ssl: ini_bool(map, "ssl", false),
            ssl_verify: match map.get("ssl_verify").and_then(|s| s.parse::<u8>().ok()) {
                Some(0) => TlsVerifyLevel::Disabled,
                Some(1) => TlsVerifyLevel::Minimal,
                Some(3) => TlsVerifyLevel::Strict,
                _ => TlsVerifyLevel::Medium,
            },
            ssl_ciphers: map.get("ssl_ciphers").cloned().unwrap_or_default(),
            retention_days: ini_parsed(map, "retention", 0),
            priority: ini_parsed(map, "priority", 0),
            enabled: ini_bool(map, "enable", true),
            required: ini_bool(map, "required", false),
            optional: ini_bool(map, "optional", false),
            send_group: ini_bool(map, "send_group", false),
            notes: map.get("notes").cloned().unwrap_or_default(),
            expire_date: map.get("expire_date").cloned().filter(|s| !s.is_empty()),
            ..ServerConfig::default()
        };
        if !sc.password.is_empty() {
            report.redacted_secrets_count += 1;
        }
        if sc.host.is_empty() {
            report
                .warnings
                .push(format!("Server '{sname}' missing host; disabled"));
            sc.enabled = false;
        }
        cfg.servers.push(sc);
        report.imported_servers.push(sname);
    }

    // Apply [categories]
    if !categories.is_empty() {
        cfg.categories.clear();
        for cname in sorted_keys(&categories) {
            let map = &categories[&cname];
            let groups = map
                .get("newzbin")
                .or_else(|| map.get("groups"))
                .map(|s| split_comma_trimmed(s))
                .unwrap_or_default();
            cfg.categories.push(CategoryConfig {
                aliases: Vec::new(),
                name: cname.clone(),
                order: ini_parsed(map, "order", 0),
                pp: ini_i32_enum(map, "pp", PostProcessLevel::from_i32),
                script: map
                    .get("script")
                    .cloned()
                    .filter(|s| !s.is_empty() && s != "None"),
                dir: map.get("dir").cloned().unwrap_or_default(),
                priority: ini_i32_enum(map, "priority", Priority::from_i32),
                groups,
            });
            report.imported_categories.push(cname);
        }
    }

    // Apply [sorters]
    if !sorters.is_empty() {
        let mut ordered: Vec<(i32, String, &HashMap<String, String>)> = sorters
            .iter()
            .map(|(sub, map)| {
                let order = ini_parsed(map, "order", 0i32);
                let name = map
                    .get("name")
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(sub.as_str())
                    .to_string();
                (order, name, map)
            })
            .collect();
        ordered.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        for (_, name, map) in ordered {
            let template = map
                .get("sort_string")
                .or_else(|| map.get("template"))
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            if template.is_empty() {
                report
                    .warnings
                    .push(format!("Sorter '{name}' missing sort_string; skipped"));
                continue;
            }
            let sort_type = map
                .get("sort_type")
                .map(|s| parse_legacy_sort_type(s))
                .unwrap_or(SortType::Generic);
            let enabled = map
                .get("is_active")
                .or_else(|| map.get("enabled"))
                .is_none_or(|v| parse_ini_bool(v));
            let categories = map
                .get("sort_cats")
                .or_else(|| map.get("categories"))
                .map(|s| {
                    split_comma_trimmed(s)
                        .into_iter()
                        .filter(|c| c != "*")
                        .collect()
                })
                .unwrap_or_default();
            let min_size_bytes = match map
                .get("min_size")
                .or_else(|| map.get("min_size_bytes"))
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
            {
                Some(raw) => match parse_size_or_bps_strict(raw) {
                    Some(bytes) => bytes,
                    None => {
                        report.warnings.push(format!(
                            "Sorter '{name}' has invalid min_size '{raw}'; defaulting to 0"
                        ));
                        0
                    }
                },
                None => 0,
            };
            let multipart_label = map
                .get("multipart_label")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            cfg.sorting.push(SortingRule {
                name,
                enabled,
                sort_type,
                template,
                categories,
                min_size_bytes,
                multipart_label,
            });
        }
    }

    // Apply [rss]
    for fname in sorted_keys(&rss_feeds) {
        let map = &rss_feeds[&fname];
        let uri = map.get("uri").cloned().unwrap_or_default();
        if uri.is_empty() {
            report
                .warnings
                .push(format!("RSS feed '{fname}' missing URI; skipped"));
            continue;
        }
        let filters = rss_filters
            .get(&fname)
            .map(|flines| {
                flines
                    .iter()
                    .filter_map(|fl| parse_legacy_rss_filter(fl))
                    .collect()
            })
            .unwrap_or_default();
        cfg.rss_feeds.push(RssFeedConfig {
            name: fname.clone(),
            uri,
            uris: Vec::new(),
            enabled: ini_bool(map, "enable", true),
            category: map
                .get("cat")
                .cloned()
                .filter(|s| !s.is_empty() && s != "*"),
            pp: ini_i32_enum(map, "pp", PostProcessLevel::from_i32),
            script: map
                .get("script")
                .cloned()
                .filter(|s| !s.is_empty() && s != "Default"),
            priority: ini_i32_enum(map, "priority", Priority::from_i32),
            filters,
            dupe_by_media: false,
            dupe_score: 0,
            poll_minutes: 0,
            download_initial: false,
            category_source: Default::default(),
            is_cart: ini_bool(map, "cart", false),
            cert_verification: true,
            feed_script: None,
            allow_duplicates: ini_bool(map, "allow_duplicates", false),
        });
        report.imported_rss_feeds.push(fname);
    }

    // Apply schedules (`<enabled> <minute> <hour> <days> <action> [arg...]` or `<minute> <hour> <days> <action> [arg...]`)
    for (idx, sline) in schedule_lines.iter().enumerate() {
        if let Some(item) = parse_legacy_schedule(idx, sline, cfg.bandwidth_max_bps) {
            cfg.schedules.push(item);
            report.imported_schedules += 1;
        } else {
            report
                .warnings
                .push(format!("Unrecognized schedule entry: '{sline}'"));
        }
    }

    // Dynamically derive legacy script environment variable prefixes from migration inputs.
    let fallback_dl_dir = misc
        .get("download_dir")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_dir());
    let effective_legacy_dl = legacy_download_dir.or(fallback_dl_dir.as_deref());
    let derived_prefixes = derive_legacy_script_env_prefixes(ini_path, effective_legacy_dl);
    if apply_legacy_script_env_prefixes(&mut cfg, &derived_prefixes)
        && !report
            .imported_keys
            .iter()
            .any(|k| k == "script_env_prefixes")
    {
        report.imported_keys.push("script_env_prefixes".into());
    }

    Ok((cfg, report))
}

fn normalize_script_env_prefix(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'').trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut upper = trimmed.to_ascii_uppercase();
    if !upper.ends_with('_') {
        upper.push('_');
    }
    let body = upper.trim_end_matches('_');
    if body.is_empty()
        || !body.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        || !body.chars().any(|c| c.is_ascii_alphabetic())
    {
        return None;
    }
    Some(upper)
}

fn derive_prefix_from_admin_filename(filename: &str) -> Option<String> {
    let lower = filename.to_ascii_lowercase();
    if !(lower.ends_with("_nzo_data") || lower.ends_with("_attrib")) {
        return None;
    }
    let head = filename.split('_').next().unwrap_or("");
    let upper_run: String = head
        .chars()
        .take_while(|c| c.is_ascii_uppercase())
        .collect();
    if upper_run.len() >= 2 && upper_run.len() <= 8 {
        Some(format!("{upper_run}_"))
    } else {
        None
    }
}

fn collect_prefixes_from_admin_dir(admin_dir: &Path, out: &mut Vec<String>) {
    let Ok(rd) = std::fs::read_dir(admin_dir) else {
        return;
    };
    let mut names: Vec<String> = rd
        .flatten()
        .filter(|e| e.path().is_file())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    for fname in names {
        if let Some(prefix) = derive_prefix_from_admin_filename(&fname) {
            if !out.contains(&prefix) {
                out.push(prefix);
            }
        }
    }
}

fn split_comma_trimmed(s: &str) -> Vec<String> {
    s.split(',')
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .map(String::from)
        .collect()
}

pub(super) fn is_admin_dir(path: &Path) -> bool {
    path.is_dir()
        && path
            .file_name()
            .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("__admin__"))
}

pub(super) fn find_admin_subdirs(dir: &Path) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut dirs: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| is_admin_dir(p))
        .collect();
    dirs.sort();
    dirs
}

fn derive_prefixes_from_legacy_download_dir(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    if !dir.is_dir() {
        return out;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return out;
    };
    let mut subdirs: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    subdirs.sort();

    for sub in subdirs {
        if is_admin_dir(&sub) {
            collect_prefixes_from_admin_dir(&sub, &mut out);
        } else {
            for ad in find_admin_subdirs(&sub) {
                collect_prefixes_from_admin_dir(&ad, &mut out);
            }
        }
    }
    out
}

fn derive_prefix_from_ini_path(ini_path: &Path) -> Option<String> {
    let stem = ini_path.file_stem()?.to_string_lossy();
    let lower = stem.to_ascii_lowercase();
    if lower.len() < 6 || lower.eq_ignore_ascii_case("nzbrush") || !lower.ends_with("nzbd") {
        return None;
    }
    let before = &lower[..lower.len() - 4];
    let letters: String = before
        .chars()
        .take_while(|c| c.is_ascii_alphabetic())
        .collect();
    if letters.len() >= 2 && letters.len() <= 16 {
        Some(format!("{}_", letters.to_ascii_uppercase()))
    } else {
        None
    }
}

/// Dynamically derive legacy script environment variable prefixes from migration inputs:
/// 1. `<legacy_download_dir>/<job>/__ADMIN__/*_nzo_data` (or `*_attrib`) leading uppercase ASCII run (len 2..=8).
/// 2. `<ini_path>` filename stem ending in `nzbd` (len >= 6, excluding `nzbrush`) leading ASCII letters.
pub fn derive_legacy_script_env_prefixes(
    ini_path: Option<&Path>,
    legacy_download_dir: Option<&Path>,
) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(dl_dir) = legacy_download_dir {
        for p in derive_prefixes_from_legacy_download_dir(dl_dir) {
            if !out.contains(&p) {
                out.push(p);
            }
        }
    }
    if let Some(ip) = ini_path {
        if let Some(p) = derive_prefix_from_ini_path(ip) {
            if !out.contains(&p) {
                out.push(p);
            }
        }
    }
    out
}

/// Insert any derived legacy prefixes ahead of `"NZBRUSH_"` in `cfg.script_env_prefixes`
/// (deduplicated, always preserving `"NZBRUSH_"`). Returns `true` if the list changed.
pub fn apply_legacy_script_env_prefixes(cfg: &mut Config, derived: &[String]) -> bool {
    let mut merged: Vec<String> = Vec::new();
    for raw in derived {
        if let Some(norm) = normalize_script_env_prefix(raw) {
            if norm != "NZBRUSH_" && !merged.contains(&norm) {
                merged.push(norm);
            }
        }
    }
    for raw in &cfg.script_env_prefixes {
        if let Some(norm) = normalize_script_env_prefix(raw) {
            if norm != "NZBRUSH_" && !merged.contains(&norm) {
                merged.push(norm);
            }
        }
    }
    merged.push("NZBRUSH_".to_string());
    if merged != cfg.script_env_prefixes {
        cfg.script_env_prefixes = merged;
        true
    } else {
        false
    }
}

fn parse_rss_action_token(tok: &str) -> Option<RssFilterAction> {
    match tok.to_ascii_uppercase().as_str() {
        "A" | "ACCEPT" => Some(RssFilterAction::Accept),
        "R" | "REJECT" => Some(RssFilterAction::Reject),
        "M" | "REQUIRES" => Some(RssFilterAction::Requires),
        "C" | "REQUIRESCAT" => Some(RssFilterAction::RequiresCat),
        ">" | "MINSIZE" => Some(RssFilterAction::MinSize),
        "<" | "MAXSIZE" => Some(RssFilterAction::MaxSize),
        "F" | "FROM" => Some(RssFilterAction::FromSeasonEpisode),
        _ => None,
    }
}

fn parse_legacy_rss_filter(line: &str) -> Option<RssFilterRule> {
    let parts: Vec<&str> = line.split(',').map(|s| s.trim()).collect();
    if parts.len() < 5 {
        return None;
    }
    let build_rule = |action: RssFilterAction,
                      pattern: &str,
                      script_tok: &str,
                      prio_tok: Option<&str>| RssFilterRule {
        dupe_mode: None,
        dupe_score: None,
        action,
        pattern: pattern.to_string(),
        category: (!parts[0].is_empty() && parts[0] != "*").then(|| parts[0].to_string()),
        pp: parts[1]
            .parse::<i32>()
            .ok()
            .and_then(PostProcessLevel::from_i32),
        script: (!script_tok.is_empty() && script_tok != "Default").then(|| script_tok.to_string()),
        priority: prio_tok
            .and_then(|s| s.parse::<i32>().ok())
            .and_then(Priority::from_i32),
        enabled: parts.get(6).is_none_or(|s| parse_ini_bool(s)),
    };
    // Layout A (compact): `cat, pp, script, action, pattern [, priority, enabled]`
    if let Some(action) = parse_rss_action_token(parts[3]) {
        return Some(build_rule(
            action,
            parts[4],
            parts[2],
            parts.get(5).copied(),
        ));
    }
    // Layout B (extended INI): `cat, pp, priority, script, action, pattern [, enabled, ...]`
    if parts.len() >= 6 {
        if let Some(action) = parse_rss_action_token(parts[4]) {
            return Some(build_rule(action, parts[5], parts[3], Some(parts[2])));
        }
    }
    None
}

fn split_ini_list(raw: &str) -> Vec<String> {
    parse_ini_list(raw).0
}

fn checked_ini_list(raw: &str) -> Option<Vec<String>> {
    let (items, balanced) = parse_ini_list(raw);
    balanced.then_some(items)
}

fn parse_ini_list(raw: &str) -> (Vec<String>, bool) {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;

    for ch in raw.chars() {
        match quote {
            Some(q) => {
                if ch == q {
                    quote = None;
                } else {
                    cur.push(ch);
                }
            }
            None => match ch {
                '"' | '\'' if cur.trim().is_empty() => {
                    cur.clear();
                    quote = Some(ch);
                }
                ',' => {
                    let trimmed = cur.trim().trim_matches('"').trim_matches('\'').trim();
                    if !trimmed.is_empty() {
                        out.push(trimmed.to_string());
                    }
                    cur.clear();
                }
                _ => cur.push(ch),
            },
        }
    }
    let trimmed = cur.trim().trim_matches('"').trim_matches('\'').trim();
    if !trimmed.is_empty() {
        out.push(trimmed.to_string());
    }
    (out, quote.is_none())
}

const SIZE_UNIT_MULTIPLIERS: [(&str, u64); 13] = [
    ("TIB", 1024 * 1024 * 1024 * 1024),
    ("TB", 1024 * 1024 * 1024 * 1024),
    ("T", 1024 * 1024 * 1024 * 1024),
    ("GIB", 1024 * 1024 * 1024),
    ("GB", 1024 * 1024 * 1024),
    ("G", 1024 * 1024 * 1024),
    ("MIB", 1024 * 1024),
    ("MB", 1024 * 1024),
    ("M", 1024 * 1024),
    ("KIB", 1024),
    ("KB", 1024),
    ("K", 1024),
    ("B", 1),
];

fn parse_non_negative_scaled(num: &str, mult: u64) -> Option<u64> {
    let num = num.trim();
    if num.is_empty() || num.starts_with('-') || num.starts_with('+') {
        return None;
    }
    if num.bytes().all(|b| b.is_ascii_digit()) {
        return num.parse::<u64>().ok()?.checked_mul(mult);
    }
    let v: f64 = num.parse().ok()?;
    if !v.is_finite() || v < 0.0 {
        return None;
    }
    let scaled = (v * mult as f64).round();
    if !scaled.is_finite() || scaled < 0.0 || scaled >= (u64::MAX as f64) {
        return None;
    }
    Some(scaled as u64)
}

fn parse_size_or_bps_strict(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.is_empty() || s.starts_with('-') || s.starts_with('+') || s.ends_with('%') {
        return None;
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        return s.parse::<u64>().ok();
    }
    let up = s.to_ascii_uppercase();
    for (suf, mult) in SIZE_UNIT_MULTIPLIERS {
        if let Some(num) = up.strip_suffix(suf) {
            return parse_non_negative_scaled(num, mult);
        }
    }
    None
}

fn parse_schedule_speedlimit(arg: &str, bandwidth_max_bps: u64) -> Option<u64> {
    let trimmed = arg.trim();
    if trimmed.is_empty() {
        return Some(0);
    }
    if let Some(pct_str) = trimmed.strip_suffix('%') {
        let pct = pct_str.trim().parse::<f64>().ok()?;
        if !pct.is_finite() || pct < 0.0 {
            return None;
        }
        let clamped = pct.clamp(0.0, 100.0);
        if bandwidth_max_bps > 0 {
            return Some(((bandwidth_max_bps as f64) * clamped / 100.0).round() as u64);
        }
        return Some(0);
    }
    if bandwidth_max_bps > 0 && trimmed.chars().all(|c| c.is_ascii_digit()) {
        if let Ok(pct) = trimmed.parse::<u64>() {
            if (1..=100).contains(&pct) {
                return Some(((bandwidth_max_bps as u128 * pct as u128) / 100) as u64);
            }
        }
    }
    parse_size_or_bps_strict(trimmed)
}

fn parse_schedule_days(tok: &str) -> Option<Vec<u8>> {
    if tok == "*" {
        return Some(Vec::new());
    }
    let mut days = Vec::new();
    for c in tok.chars() {
        if c == ',' {
            continue;
        }
        let d = c.to_digit(10)? as u8;
        if !(1..=7).contains(&d) {
            return None;
        }
        if !days.contains(&d) {
            days.push(d);
        }
    }
    if days.is_empty() {
        None
    } else {
        Some(days)
    }
}

fn parse_legacy_schedule_action(
    action_tok: &str,
    arg: &str,
    bandwidth_max_bps: u64,
) -> Option<ScheduleAction> {
    match action_tok.to_ascii_lowercase().as_str() {
        "pause" | "pause_all" => Some(ScheduleAction::PauseDownload),
        "resume" | "resume_all" => Some(ScheduleAction::ResumeDownload),
        "pause_post" => Some(ScheduleAction::PausePostProc),
        "resume_post" => Some(ScheduleAction::ResumePostProc),
        "speedlimit" | "speedlimit_abs" => Some(ScheduleAction::SpeedLimit {
            bps: parse_schedule_speedlimit(arg, bandwidth_max_bps)?,
        }),
        "enable_server" => Some(ScheduleAction::EnableServer {
            server: arg.to_string(),
        }),
        "disable_server" => Some(ScheduleAction::DisableServer {
            server: arg.to_string(),
        }),
        "scan_folder" => Some(ScheduleAction::ScanWatchDir),
        "rss_scan" | "read_rss" | "enable_rss" => Some(ScheduleAction::ReadRss),
        "backup" => Some(ScheduleAction::Backup),
        "purge_history" => Some(ScheduleAction::PurgeHistory),
        "reset_quota" => Some(ScheduleAction::ResetQuota),
        _ => None,
    }
}

fn parse_legacy_schedule(idx: usize, line: &str, bandwidth_max_bps: u64) -> Option<ScheduleItem> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 4 {
        return None;
    }

    let parse_tail = |enabled: bool, tail: &[&str]| -> Option<ScheduleItem> {
        let minute: u8 = tail[0].parse().ok()?;
        let hour: u8 = tail[1].parse().ok()?;
        if minute > 59 || hour > 23 {
            return None;
        }
        let days = parse_schedule_days(tail[2])?;
        let arg = if tail.len() > 4 {
            tail[4..].join(" ")
        } else {
            String::new()
        };
        let action = parse_legacy_schedule_action(tail[3], &arg, bandwidth_max_bps)?;
        Some(ScheduleItem {
            id: format!("migrated_{idx}"),
            enabled,
            days,
            hour,
            minute,
            priority: idx as i32,
            action,
        })
    };

    // Format A (5+ tokens): `<enabled> <minute> <hour> <days> <action> [arg...]`
    if parts.len() >= 5 && (parts[0] == "0" || parts[0] == "1") {
        if let Some(item) = parse_tail(parts[0] != "0", &parts[1..]) {
            return Some(item);
        }
    }
    // Format B (4+ tokens): `<minute> <hour> <days> <action> [arg...]`
    parse_tail(true, &parts)
}

fn sorted_keys<V>(map: &std::collections::HashMap<String, V>) -> Vec<String> {
    let mut keys: Vec<String> = map.keys().cloned().collect();
    keys.sort();
    keys
}

fn ini_bool(map: &std::collections::HashMap<String, String>, key: &str, default: bool) -> bool {
    map.get(key).map_or(default, |v| parse_ini_bool(v))
}

fn ini_parsed<T: std::str::FromStr>(
    map: &std::collections::HashMap<String, String>,
    key: &str,
    default: T,
) -> T {
    map.get(key).and_then(|s| s.parse().ok()).unwrap_or(default)
}

fn ini_i32_enum<T>(
    map: &std::collections::HashMap<String, String>,
    key: &str,
    from_i32: fn(i32) -> Option<T>,
) -> Option<T> {
    map.get(key)
        .and_then(|s| s.parse::<i32>().ok())
        .and_then(from_i32)
}

fn parse_ini_bool_checked(s: &str) -> Option<bool> {
    match s.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "on" | "yes" => Some(true),
        "0" | "false" | "off" | "no" => Some(false),
        _ => None,
    }
}

fn parse_ini_bool(s: &str) -> bool {
    parse_ini_bool_checked(s).unwrap_or(false)
}

fn parse_legacy_sort_type(raw: &str) -> SortType {
    for tok in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        match tok.to_ascii_lowercase().as_str() {
            "1" | "tv" | "series" => return SortType::Tv,
            "2" | "date" => return SortType::Date,
            "3" | "movie" | "movies" => return SortType::Movie,
            "0" | "generic" => return SortType::Generic,
            _ => {}
        }
    }
    SortType::Generic
}

fn parse_minutes(raw: &str) -> Option<u64> {
    raw.parse::<u32>().ok().map(u64::from)
}

fn parse_dup_action(raw: &str) -> Option<crate::config::DupAction> {
    use crate::config::DupAction;
    match raw {
        "0" => Some(DupAction::Off),
        "1" => Some(DupAction::Ignore),
        "2" => Some(DupAction::Pause),
        "3" => Some(DupAction::Fail),
        "4" => Some(DupAction::Tag),
        _ => None,
    }
}

fn parse_legacy_quota_period(raw: &str) -> Option<QuotaPeriod> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "none" => Some(QuotaPeriod::None),
        "x" | "manual" => Some(QuotaPeriod::Manual),
        "d" | "day" => Some(QuotaPeriod::Day),
        "w" | "week" => Some(QuotaPeriod::Week),
        "m" | "month" => Some(QuotaPeriod::Month),
        _ => None,
    }
}

fn parse_legacy_history_retention(raw: &str) -> Option<HistoryRetention> {
    if let Some(p) = HistoryRetention::parse(raw) {
        return Some(p);
    }
    let trimmed = raw.trim().to_ascii_lowercase();
    match trimmed.as_str() {
        "0" => Some(HistoryRetention::All),
        "-1" => Some(HistoryRetention::Archive),
        _ => {
            if let Some(days) = trimmed.strip_suffix('d') {
                days.trim()
                    .parse::<std::num::NonZeroU32>()
                    .ok()
                    .map(HistoryRetention::Days)
            } else {
                trimmed
                    .parse::<std::num::NonZeroU32>()
                    .ok()
                    .map(HistoryRetention::Keep)
            }
        }
    }
}
