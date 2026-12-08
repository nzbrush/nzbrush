mod pickle;
mod queue;
#[cfg(test)]
mod tests;

pub use queue::{
    import_legacy_history_json, import_legacy_queue_json, import_legacy_queue_json_detailed,
};

use crate::config::{
    CategoryConfig, Config, NotificationChannel, NotificationChannelKind, NotifyEvent,
    PostProcessLevel, Priority, RssFeedConfig, RssFilterAction, RssFilterRule, ScheduleAction,
    ScheduleItem, ServerConfig, SmtpTlsMode, TlsVerifyLevel,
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

    // Parse simple nested INI format (`[section]`, `[[subsection]]`)
    let mut section = String::new();
    let mut subsection = String::new();
    let mut misc: HashMap<String, String> = HashMap::new();
    let mut servers: HashMap<String, HashMap<String, String>> = HashMap::new();
    let mut categories: HashMap<String, HashMap<String, String>> = HashMap::new();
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

    // Apply [misc]
    if let Some(v) = misc.get("download_dir").filter(|s| !s.is_empty()) {
        cfg.download_dir = PathBuf::from(v);
        report.imported_keys.push("download_dir".into());
    }
    if let Some(v) = misc.get("complete_dir").filter(|s| !s.is_empty()) {
        cfg.complete_dir = PathBuf::from(v);
        report.imported_keys.push("complete_dir".into());
    }
    if let Some(v) = misc.get("dirscan_dir").filter(|s| !s.is_empty()) {
        cfg.watch_dir = Some(PathBuf::from(v));
        report.imported_keys.push("watch_dir".into());
    }
    if let Some(v) = misc.get("script_dir").filter(|s| !s.is_empty()) {
        cfg.script_dir = Some(PathBuf::from(v));
        report.imported_keys.push("script_dir".into());
    }
    if let Some(v) = misc.get("api_key").filter(|s| !s.is_empty()) {
        cfg.api_key = v.clone();
        report.redacted_secrets_count += 1;
        report.imported_keys.push("api_key (redacted)".into());
    }
    if let Some(v) = misc.get("nzb_key").filter(|s| !s.is_empty()) {
        cfg.nzb_key = v.clone();
        report.redacted_secrets_count += 1;
        report.imported_keys.push("nzb_key (redacted)".into());
    }
    if let Some(v) = misc.get("socks5_proxy_url").filter(|s| !s.is_empty()) {
        cfg.proxy.socks5_url = Some(v.clone());
        report.redacted_secrets_count += 1;
        report
            .imported_keys
            .push("socks5_proxy_url (redacted)".into());
    }
    if let Some(v) = misc.get("url_base") {
        cfg.url_base = v.clone();
        report.imported_keys.push("url_base".into());
    }
    if let Some(v) = misc.get("port").and_then(|s| s.parse::<u16>().ok()) {
        cfg.port = v;
        report.imported_keys.push("port".into());
    }
    if let Some(v) = misc.get("direct_unpack") {
        cfg.direct_unpack = parse_ini_bool(v);
        report.imported_keys.push("direct_unpack".into());
    }
    if let Some(v) = misc.get("allow_incomplete_nzb") {
        cfg.allow_incomplete_nzb = parse_ini_bool(v);
        report.imported_keys.push("allow_incomplete_nzb".into());
    }
    if let Some(v) = misc.get("rss_rate").and_then(|s| s.parse::<u64>().ok()) {
        cfg.rss_rate_mins = v.max(1);
        report.imported_keys.push("rss_rate_mins".into());
    }
    if let Some(v) = misc.get("bandwidth_max").filter(|s| !s.is_empty()) {
        let max_bps = parse_size_or_bps(v);
        cfg.bandwidth_max_bps = max_bps;
        report.imported_keys.push("bandwidth_max_bps".into());
    }
    if let Some(v) = misc
        .get("bandwidth_perc")
        .and_then(|s| s.parse::<u8>().ok())
    {
        let pct = v.min(100);
        cfg.speedlimit_percent = Some(pct);
        if cfg.bandwidth_max_bps > 0 && pct > 0 {
            cfg.bandwidth_limit_bps = ((cfg.bandwidth_max_bps as u128 * pct as u128) / 100) as u64;
        }
        report.imported_keys.push("speedlimit_percent".into());
    }
    if let Some(v) = misc.get("script_env_prefixes").filter(|s| !s.is_empty()) {
        let explicit: Vec<String> = v
            .split(',')
            .filter_map(normalize_script_env_prefix)
            .collect();
        if !explicit.is_empty() {
            apply_legacy_script_env_prefixes(&mut cfg, &explicit);
            report.imported_keys.push("script_env_prefixes".into());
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

    // Apply email notification settings from [misc]
    if misc.get("email_endjob").map(|v| v != "0").unwrap_or(false)
        || misc
            .get("email_server")
            .map(|s| !s.is_empty())
            .unwrap_or(false)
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
            let to: Vec<String> = misc
                .get("email_to")
                .map(|s| {
                    s.split(',')
                        .map(|x| x.trim().to_string())
                        .filter(|x| !x.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            let tls_mode = if port == 465 {
                SmtpTlsMode::ImplicitTls
            } else if port == 587 {
                SmtpTlsMode::StartTls
            } else {
                SmtpTlsMode::Plain
            };
            cfg.notifications.push(NotificationChannel {
                name: "email".into(),
                enabled: true,
                kind: NotificationChannelKind::Smtp {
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
                events: vec![NotifyEvent::Complete, NotifyEvent::Failed],
                categories: vec![],
            });
            report.imported_notifications.push("email".into());
        }
    }

    // Apply [apprise]
    if apprise
        .get("apprise_enable")
        .map(|v| parse_ini_bool(v))
        .unwrap_or(false)
    {
        let urls: Vec<String> = apprise
            .get("apprise_urls")
            .map(|s| {
                s.split(',')
                    .map(|u| u.trim().to_string())
                    .filter(|u| !u.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        if !urls.is_empty() {
            report.redacted_secrets_count += urls.len();
            cfg.notifications.push(NotificationChannel {
                name: "apprise".into(),
                enabled: true,
                kind: NotificationChannelKind::Apprise { urls },
                events: vec![],
                categories: vec![],
            });
            report.imported_notifications.push("apprise".into());
        }
    }

    // Apply [nscript]
    if nscript
        .get("nscript_enable")
        .map(|v| parse_ini_bool(v))
        .unwrap_or(false)
    {
        if let Some(sc) = nscript
            .get("nscript_script")
            .filter(|s| !s.is_empty() && *s != "None")
        {
            cfg.notifications.push(NotificationChannel {
                name: "nscript".into(),
                enabled: true,
                kind: NotificationChannelKind::Script {
                    script_name: sc.clone(),
                },
                events: vec![],
                categories: vec![],
            });
            report.imported_notifications.push("nscript".into());
        }
    }

    // Apply [ncenter]
    if ncenter
        .get("ncenter_enable")
        .map(|v| parse_ini_bool(v))
        .unwrap_or(false)
    {
        cfg.notifications.push(NotificationChannel {
            name: "desktop".into(),
            enabled: true,
            kind: NotificationChannelKind::Desktop,
            events: vec![],
            categories: vec![],
        });
        report.imported_notifications.push("desktop".into());
    }

    // Apply [servers]
    let mut server_names: Vec<String> = servers.keys().cloned().collect();
    server_names.sort();
    for sname in server_names {
        let map = &servers[&sname];
        let mut sc = ServerConfig {
            name: sname.clone(),
            display_name: map
                .get("displayname")
                .cloned()
                .unwrap_or_else(|| sname.clone()),
            host: map.get("host").cloned().unwrap_or_default(),
            port: map.get("port").and_then(|s| s.parse().ok()).unwrap_or(119),
            username: map.get("username").cloned().unwrap_or_default(),
            password: map.get("password").cloned().unwrap_or_default(),
            connections: map
                .get("connections")
                .and_then(|s| s.parse().ok())
                .unwrap_or(4),
            timeout_secs: map
                .get("timeout")
                .and_then(|s| s.parse().ok())
                .unwrap_or(60),
            ssl: map.get("ssl").map(|v| parse_ini_bool(v)).unwrap_or(false),
            ssl_verify: match map.get("ssl_verify").and_then(|s| s.parse::<u8>().ok()) {
                Some(0) => TlsVerifyLevel::Disabled,
                Some(1) => TlsVerifyLevel::Minimal,
                Some(3) => TlsVerifyLevel::Strict,
                _ => TlsVerifyLevel::Medium,
            },
            ssl_ciphers: map.get("ssl_ciphers").cloned().unwrap_or_default(),
            retention_days: map
                .get("retention")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0),
            priority: map
                .get("priority")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0),
            enabled: map.get("enable").map(|v| parse_ini_bool(v)).unwrap_or(true),
            required: map
                .get("required")
                .map(|v| parse_ini_bool(v))
                .unwrap_or(false),
            optional: map
                .get("optional")
                .map(|v| parse_ini_bool(v))
                .unwrap_or(false),
            send_group: map
                .get("send_group")
                .map(|v| parse_ini_bool(v))
                .unwrap_or(false),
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
        let mut cnames: Vec<String> = categories.keys().cloned().collect();
        cnames.sort();
        for cname in cnames {
            let map = &categories[&cname];
            let pp = map
                .get("pp")
                .and_then(|s| s.parse::<i32>().ok())
                .and_then(PostProcessLevel::from_i32);
            let priority = map
                .get("priority")
                .and_then(|s| s.parse::<i32>().ok())
                .and_then(Priority::from_i32);
            let groups = map
                .get("newzbin")
                .or_else(|| map.get("groups"))
                .map(|s| {
                    s.split(',')
                        .map(|g| g.trim().to_string())
                        .filter(|g| !g.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            cfg.categories.push(CategoryConfig {
                name: cname.clone(),
                order: map.get("order").and_then(|s| s.parse().ok()).unwrap_or(0),
                pp,
                script: map
                    .get("script")
                    .cloned()
                    .filter(|s| !s.is_empty() && s != "None"),
                dir: map.get("dir").cloned().unwrap_or_default(),
                priority,
                groups,
            });
            report.imported_categories.push(cname);
        }
    }

    // Apply [rss]
    let mut feed_names: Vec<String> = rss_feeds.keys().cloned().collect();
    feed_names.sort();
    for fname in feed_names {
        let map = &rss_feeds[&fname];
        let uri = map.get("uri").cloned().unwrap_or_default();
        if uri.is_empty() {
            report
                .warnings
                .push(format!("RSS feed '{fname}' missing URI; skipped"));
            continue;
        }
        let mut filters = Vec::new();
        if let Some(flines) = rss_filters.get(&fname) {
            for fl in flines {
                if let Some(rule) = parse_legacy_rss_filter(fl) {
                    filters.push(rule);
                }
            }
        }
        cfg.rss_feeds.push(RssFeedConfig {
            name: fname.clone(),
            uri,
            uris: Vec::new(),
            enabled: map.get("enable").map(|v| parse_ini_bool(v)).unwrap_or(true),
            category: map
                .get("cat")
                .cloned()
                .filter(|s| !s.is_empty() && s != "*"),
            pp: map
                .get("pp")
                .and_then(|s| s.parse::<i32>().ok())
                .and_then(PostProcessLevel::from_i32),
            script: map
                .get("script")
                .cloned()
                .filter(|s| !s.is_empty() && s != "Default"),
            priority: map
                .get("priority")
                .and_then(|s| s.parse::<i32>().ok())
                .and_then(Priority::from_i32),
            filters,
            is_cart: map.get("cart").map(|v| parse_ini_bool(v)).unwrap_or(false),
            allow_duplicates: map
                .get("allow_duplicates")
                .map(|v| parse_ini_bool(v))
                .unwrap_or(false),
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
        let name = sub
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        if name.eq_ignore_ascii_case("__admin__") {
            collect_prefixes_from_admin_dir(&sub, &mut out);
            continue;
        }
        if let Ok(job_rd) = std::fs::read_dir(&sub) {
            let mut admin_dirs: Vec<PathBuf> = job_rd
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.is_dir()
                        && p.file_name()
                            .map(|n| n.to_string_lossy().eq_ignore_ascii_case("__admin__"))
                            .unwrap_or(false)
                })
                .collect();
            admin_dirs.sort();
            for ad in admin_dirs {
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
    // Layout A (compact): `cat, pp, script, action, pattern [, priority, enabled]`
    if let Some(action) = parse_rss_action_token(parts[3]) {
        return Some(RssFilterRule {
            action,
            pattern: parts[4].to_string(),
            category: (!parts[0].is_empty() && parts[0] != "*").then(|| parts[0].to_string()),
            pp: parts[1]
                .parse::<i32>()
                .ok()
                .and_then(PostProcessLevel::from_i32),
            script: (!parts[2].is_empty() && parts[2] != "Default").then(|| parts[2].to_string()),
            priority: parts
                .get(5)
                .and_then(|s| s.parse::<i32>().ok())
                .and_then(Priority::from_i32),
            enabled: parts.get(6).map(|s| parse_ini_bool(s)).unwrap_or(true),
        });
    }
    // Layout B (extended INI): `cat, pp, priority, script, action, pattern [, enabled, ...]`
    if parts.len() >= 6 {
        if let Some(action) = parse_rss_action_token(parts[4]) {
            return Some(RssFilterRule {
                action,
                pattern: parts[5].to_string(),
                category: (!parts[0].is_empty() && parts[0] != "*").then(|| parts[0].to_string()),
                pp: parts[1]
                    .parse::<i32>()
                    .ok()
                    .and_then(PostProcessLevel::from_i32),
                priority: parts[2].parse::<i32>().ok().and_then(Priority::from_i32),
                script: (!parts[3].is_empty() && parts[3] != "Default")
                    .then(|| parts[3].to_string()),
                enabled: parts.get(6).map(|s| parse_ini_bool(s)).unwrap_or(true),
            });
        }
    }
    None
}

fn split_ini_list(raw: &str) -> Vec<String> {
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
    out
}

fn parse_size_or_bps(s: &str) -> u64 {
    let t = s.trim().to_ascii_uppercase();
    for (suf, mult) in [
        ("GB", 1024u64 * 1024 * 1024),
        ("MB", 1024u64 * 1024),
        ("KB", 1024u64),
        ("G", 1024u64 * 1024 * 1024),
        ("M", 1024u64 * 1024),
        ("K", 1024u64),
        ("B", 1u64),
    ] {
        if let Some(n) = t.strip_suffix(suf) {
            if let Ok(v) = n.trim().parse::<f64>() {
                return (v * mult as f64).round().max(0.0) as u64;
            }
        }
    }
    t.parse::<u64>().unwrap_or(0)
}

fn parse_schedule_speedlimit(arg: &str, bandwidth_max_bps: u64) -> u64 {
    let trimmed = arg.trim();
    if trimmed.is_empty() {
        return 0;
    }
    if let Some(pct_str) = trimmed.strip_suffix('%') {
        if let Ok(pct) = pct_str.trim().parse::<f64>() {
            let clamped = pct.clamp(0.0, 100.0);
            if bandwidth_max_bps > 0 {
                return ((bandwidth_max_bps as f64) * clamped / 100.0).round() as u64;
            }
        }
        return 0;
    }
    if bandwidth_max_bps > 0 && trimmed.chars().all(|c| c.is_ascii_digit()) {
        if let Ok(pct) = trimmed.parse::<u64>() {
            if (1..=100).contains(&pct) {
                return ((bandwidth_max_bps as u128 * pct as u128) / 100) as u64;
            }
        }
    }
    parse_size_or_bps(trimmed)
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
            bps: parse_schedule_speedlimit(arg, bandwidth_max_bps),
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

    // Format A (5+ tokens): `<enabled> <minute> <hour> <days> <action> [arg...]`
    // e.g. `1 33 3 1234567 pause` or `0 15 22 12345 speedlimit 2M`
    if parts.len() >= 5 && (parts[0] == "0" || parts[0] == "1") {
        let arg = if parts.len() > 5 {
            parts[5..].join(" ")
        } else {
            String::new()
        };
        if let Some(action) = parse_legacy_schedule_action(parts[4], &arg, bandwidth_max_bps) {
            if let (Ok(minute), Ok(hour)) = (parts[1].parse::<u8>(), parts[2].parse::<u8>()) {
                if minute <= 59 && hour <= 23 {
                    if let Some(days) = parse_schedule_days(parts[3]) {
                        return Some(ScheduleItem {
                            id: format!("migrated_{idx}"),
                            enabled: parts[0] != "0",
                            days,
                            hour,
                            minute,
                            priority: idx as i32,
                            action,
                        });
                    }
                }
            }
        }
    }

    // Format B (4+ tokens): `<minute> <hour> <days> <action> [arg...]`
    // e.g. `0 23 * speedlimit 500K` or `30 8 12345 pause`
    let minute: u8 = parts[0].parse().ok()?;
    let hour: u8 = parts[1].parse().ok()?;
    if minute > 59 || hour > 23 {
        return None;
    }
    let days = parse_schedule_days(parts[2])?;
    let arg = if parts.len() > 4 {
        parts[4..].join(" ")
    } else {
        String::new()
    };
    let action = parse_legacy_schedule_action(parts[3], &arg, bandwidth_max_bps)?;
    Some(ScheduleItem {
        id: format!("migrated_{idx}"),
        enabled: true,
        days,
        hour,
        minute,
        priority: idx as i32,
        action,
    })
}

fn parse_ini_bool(s: &str) -> bool {
    matches!(
        s.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}
