use crate::config::{
    CategoryConfig, Config, NotificationChannel, NotificationChannelKind, NotifyEvent,
    PostProcessLevel, Priority, RssFeedConfig, RssFilterAction, RssFilterRule, ScheduleAction,
    ScheduleItem, ServerConfig, SmtpTlsMode, TlsVerifyLevel,
};
use crate::error::Result;
use crate::nzb::{parse_nzb, NzbDocument};
use crate::state::{HistoryRecord, JobRecord, JobSource, JobStatus, StateStore};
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
            let val = v.trim().trim_matches('"').to_string();
            match section.as_str() {
                "misc" => {
                    if key == "schedules" && !val.is_empty() {
                        for item in val.split(',') {
                            let t = item.trim().trim_matches('"').trim_matches('\'');
                            if !t.is_empty() {
                                schedule_lines.push(t.to_string());
                            }
                        }
                    } else {
                        misc.insert(key, val);
                    }
                }
                "servers" if !subsection.is_empty() => {
                    servers.entry(subsection.clone()).or_default().insert(key, val);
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
        report.imported_keys.push("socks5_proxy_url (redacted)".into());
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
    if let Some(v) = misc.get("bandwidth_perc").and_then(|s| s.parse::<u8>().ok()) {
        let pct = v.min(100);
        cfg.speedlimit_percent = Some(pct);
        if cfg.bandwidth_max_bps > 0 && pct > 0 {
            cfg.bandwidth_limit_bps =
                ((cfg.bandwidth_max_bps as u128 * pct as u128) / 100) as u64;
        }
        report.imported_keys.push("speedlimit_percent".into());
    }

    // Apply email notification settings from [misc]
    if misc.get("email_endjob").map(|v| v != "0").unwrap_or(false)
        || misc.get("email_server").map(|s| !s.is_empty()).unwrap_or(false)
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
        if let Some(sc) = nscript.get("nscript_script").filter(|s| !s.is_empty() && *s != "None") {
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
            expire_date: map
                .get("expire_date")
                .cloned()
                .filter(|s| !s.is_empty()),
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
                script: map.get("script").cloned().filter(|s| !s.is_empty() && s != "None"),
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
            enabled: map.get("enable").map(|v| parse_ini_bool(v)).unwrap_or(true),
            category: map.get("cat").cloned().filter(|s| !s.is_empty() && s != "*"),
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

    // Apply schedules (`minute hour days action [arg]`)
    for (idx, sline) in schedule_lines.iter().enumerate() {
        if let Some(item) = parse_legacy_schedule(idx, sline) {
            cfg.schedules.push(item);
            report.imported_schedules += 1;
        } else {
            report
                .warnings
                .push(format!("Unrecognized schedule entry: '{sline}'"));
        }
    }

    Ok((cfg, report))
}

/// Import exported history JSON records into a `StateStore`.
/// Supports raw `Vec<HistoryRecord>`, `{"slots": [...]}`, and `{"history": {"slots": [...]}}`.
pub fn import_legacy_history_json(store: &StateStore, json_text: &str) -> Result<usize> {
    let val: serde_json::Value = serde_json::from_str(json_text)
        .map_err(|e| crate::error::NzbError::Parse(format!("Invalid history JSON: {e}")))?;

    let items: &[serde_json::Value] = if let Some(arr) = val.as_array() {
        arr.as_slice()
    } else if let Some(arr) = val
        .get("history")
        .and_then(|h| h.get("slots"))
        .and_then(|s| s.as_array())
    {
        arr.as_slice()
    } else if let Some(arr) = val.get("slots").and_then(|s| s.as_array()) {
        arr.as_slice()
    } else {
        return Err(crate::error::NzbError::Parse(
            "History JSON must be an array or object with 'slots' / 'history.slots'".into(),
        ));
    };

    let mut count = 0usize;
    for item in items {
        let rec = if let Ok(exact) = serde_json::from_value::<HistoryRecord>(item.clone()) {
            exact
        } else {
            let nzo_id = item
                .get("nzo_id")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(String::from)
                .unwrap_or_else(|| format!("migrated_nzo_{count}"));
            let name = item
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("unnamed")
                .to_string();
            let storage = item
                .get("storage")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let path = item
                .get("path")
                .and_then(|v| v.as_str())
                .map(String::from)
                .unwrap_or_else(|| storage.clone());
            HistoryRecord {
                nzo_id,
                nzb_name: item
                    .get("nzb_name")
                    .and_then(|v| v.as_str())
                    .map(String::from)
                    .unwrap_or_else(|| format!("{name}.nzb")),
                name,
                category: item
                    .get("category")
                    .and_then(|v| v.as_str())
                    .unwrap_or("*")
                    .to_string(),
                pp: item
                    .get("pp")
                    .and_then(|v| v.as_str())
                    .unwrap_or("D")
                    .to_string(),
                script: item
                    .get("script")
                    .and_then(|v| v.as_str())
                    .unwrap_or("None")
                    .to_string(),
                status: item
                    .get("status")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Completed")
                    .to_string(),
                fail_message: item
                    .get("fail_message")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                bytes: item.get("bytes").and_then(|v| v.as_u64()).unwrap_or(0),
                storage,
                path,
                completed: item.get("completed").and_then(|v| v.as_i64()).unwrap_or(0),
                download_time: item
                    .get("download_time")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0),
                postproc_time: item
                    .get("postproc_time")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0),
                archived: item
                    .get("archived")
                    .or_else(|| item.get("archive"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
                stage_log: item
                    .get("stage_log")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default(),
                retry_count: item
                    .get("retry_count")
                    .or_else(|| item.get("retry"))
                    .and_then(|v| v.as_u64())
                    .map(|n| n as u32)
                    .unwrap_or(0),
                password: item
                    .get("password")
                    .and_then(|v| v.as_str())
                    .map(String::from),
                failure_url: item
                    .get("failure_url")
                    .and_then(|v| v.as_str())
                    .map(String::from),
                content_hash: item
                    .get("content_hash")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            }
        };
        store.upsert_history(&rec)?;
        count += 1;
    }
    Ok(count)
}

/// Import active/paused queue JSON (`{"queue": {"slots": [...]}}` or array) and migrate any
/// matching `.nzb` / `.nzb.gz` (including nested `__ADMIN__/*.nzb.gz`) + partial downloaded files
/// from `legacy_download_dir` into NZBrush `work_dir`s.
///
/// Any slot whose NZB cannot be located or contains 0 files is skipped (with a warning) rather than
/// inserting a hollow job that could falsely complete with 0 files.
pub fn import_legacy_queue_json(
    store: &StateStore,
    download_dir: &Path,
    json_text: &str,
    legacy_download_dir: Option<&Path>,
) -> Result<usize> {
    let (count, _files, _warnings) =
        import_legacy_queue_json_detailed(store, download_dir, json_text, legacy_download_dir)?;
    Ok(count)
}

/// Detailed variant of `import_legacy_queue_json` returning `(imported_jobs, imported_files, warnings)`.
pub fn import_legacy_queue_json_detailed(
    store: &StateStore,
    download_dir: &Path,
    json_text: &str,
    legacy_download_dir: Option<&Path>,
) -> Result<(usize, usize, Vec<String>)> {
    let val: serde_json::Value = serde_json::from_str(json_text)
        .map_err(|e| crate::error::NzbError::Parse(format!("Invalid queue JSON: {e}")))?;

    let items: &[serde_json::Value] = if let Some(arr) = val.as_array() {
        arr.as_slice()
    } else if let Some(arr) = val
        .get("queue")
        .and_then(|q| q.get("slots"))
        .and_then(|s| s.as_array())
    {
        arr.as_slice()
    } else if let Some(arr) = val.get("slots").and_then(|s| s.as_array()) {
        arr.as_slice()
    } else {
        return Err(crate::error::NzbError::Parse(
            "Queue JSON must be an array or object with 'slots' / 'queue.slots'".into(),
        ));
    };

    std::fs::create_dir_all(download_dir)?;
    let mut count = 0usize;
    let mut total_files = 0usize;
    let mut warnings = Vec::new();

    for (idx, item) in items.iter().enumerate() {
        let nzo_id = item
            .get("nzo_id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(|| format!("migrated_q_{idx}"));
        let name = item
            .get("filename")
            .or_else(|| item.get("name"))
            .and_then(|v| v.as_str())
            .unwrap_or("migrated_job")
            .to_string();
        let category = item
            .get("cat")
            .or_else(|| item.get("category"))
            .and_then(|v| v.as_str())
            .unwrap_or("*")
            .to_string();
        let status_str = item
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("Paused");
        let paused = status_str.eq_ignore_ascii_case("paused");
        let priority = item
            .get("priority")
            .and_then(|v| v.as_i64())
            .and_then(|n| Priority::from_i32(n as i32))
            .unwrap_or(Priority::Normal);
        let pp_level = item
            .get("pp")
            .and_then(|v| v.as_i64())
            .and_then(|n| PostProcessLevel::from_i32(n as i32))
            .unwrap_or(PostProcessLevel::Delete);
        let script = item
            .get("script")
            .and_then(|v| v.as_str())
            .unwrap_or("None")
            .to_string();
        let password = item
            .get("password")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(String::from);

        let candidate_dir = find_legacy_job_dir(item, &nzo_id, &name, legacy_download_dir);
        let parsed_doc = candidate_dir
            .as_deref()
            .and_then(locate_legacy_nzb_in_dir);

        let Some(nzb) = parsed_doc.filter(|d| !d.files.is_empty()) else {
            warnings.push(format!(
                "Skipped queue item '{}' ({}): no valid .nzb or .nzb.gz found in legacy incomplete directory",
                name, nzo_id
            ));
            continue;
        };

        let work_dir = download_dir.join(&nzo_id);
        std::fs::create_dir_all(&work_dir)?;

        // Copy partial downloaded data files (excluding __ADMIN__ metadata and raw .nzb/.nzb.gz files)
        if let Some(ref cdir) = candidate_dir {
            if let Ok(rd) = std::fs::read_dir(cdir) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    if p.is_file() {
                        let lower = entry.file_name().to_string_lossy().to_ascii_lowercase();
                        if lower.ends_with(".nzb") || lower.ends_with(".nzb.gz") {
                            continue;
                        }
                        let dst = work_dir.join(entry.file_name());
                        let _ = std::fs::copy(&p, &dst);
                    }
                }
            }
        }

        let declared_bytes = item
            .get("bytes")
            .and_then(|v| v.as_u64())
            .filter(|&b| b > 0)
            .unwrap_or_else(|| nzb.total_declared_bytes());
        let order = store.next_queue_order()?;
        let job = JobRecord {
            nzo_id: nzo_id.clone(),
            name: name.clone(),
            source: JobSource {
                kind: "migrated".into(),
                origin: "legacy_queue_json".into(),
                original_filename: Some(format!("{name}.nzb")),
            },
            category,
            priority,
            pp_level,
            script,
            password,
            status: if paused {
                JobStatus::Paused
            } else {
                JobStatus::Queued
            },
            paused,
            fail_message: String::new(),
            recovered_incomplete: false,
            recovered_files: 0,
            recovered_segments: 0,
            warnings: Vec::new(),
            content_hash: nzb.content_hash.clone(),
            failure_url: None,
            work_dir,
            final_dir: None,
            queue_order: order,
            created_at: jiff::Timestamp::now().as_second(),
            completed_at: None,
            bytes_total: declared_bytes,
            bytes_downloaded: 0,
            post_date: nzb.oldest_post_date(),
            retry_count: 0,
            pre_check_done: false,
            duplicate_of: None,
            published: false,
            stage_log: Vec::new(),
        };
        total_files += nzb.files.len();
        store.insert_job(&job, &nzb)?;
        count += 1;
    }

    Ok((count, total_files, warnings))
}

fn find_legacy_job_dir(
    item: &serde_json::Value,
    nzo_id: &str,
    name: &str,
    legacy_download_dir: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(storage) = item
        .get("storage")
        .or_else(|| item.get("work_dir"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        let p = PathBuf::from(storage);
        if p.is_dir() {
            return Some(p);
        }
    }
    let leg_root = legacy_download_dir?;
    if !leg_root.is_dir() {
        return None;
    }
    let sanitized = crate::nzb::sanitize_filename(name);
    for cand in [
        leg_root.join(nzo_id),
        leg_root.join(name),
        leg_root.join(&sanitized),
    ] {
        if cand.is_dir() {
            return Some(cand);
        }
    }
    // Case-insensitive directory fallback inside legacy_download_dir
    if let Ok(rd) = std::fs::read_dir(leg_root) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                let dname = entry.file_name().to_string_lossy().into_owned();
                if dname.eq_ignore_ascii_case(nzo_id)
                    || dname.eq_ignore_ascii_case(name)
                    || dname.eq_ignore_ascii_case(&sanitized)
                {
                    return Some(p);
                }
            }
        }
    }
    None
}

fn locate_legacy_nzb_in_dir(job_dir: &Path) -> Option<NzbDocument> {
    // 1. Check nested `__ADMIN__` subdirectory first (standard legacy layout: `<job>/__ADMIN__/*.nzb.gz`)
    if let Ok(rd) = std::fs::read_dir(job_dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir()
                && entry
                    .file_name()
                    .to_string_lossy()
                    .eq_ignore_ascii_case("__admin__")
            {
                if let Some(doc) = find_and_parse_nzb_in_flat_dir(&p) {
                    return Some(doc);
                }
            }
        }
    }
    // 2. Fallback to top-level `.nzb.gz` or `.nzb` directly in `<job_dir>`
    find_and_parse_nzb_in_flat_dir(job_dir)
}

fn find_and_parse_nzb_in_flat_dir(dir: &Path) -> Option<NzbDocument> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    let rd = std::fs::read_dir(dir).ok()?;
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_file() {
            let lower = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if lower.ends_with(".nzb.gz") || lower.ends_with(".nzb") {
                candidates.push(p);
            }
        }
    }
    candidates.sort();
    for p in candidates {
        let lower = p
            .file_name()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        let raw = match std::fs::read(&p) {
            Ok(b) => b,
            Err(_) => continue,
        };
        let xml_bytes = if lower.ends_with(".nzb.gz") {
            use std::io::Read;
            let mut gz = flate2::read::GzDecoder::new(raw.as_slice());
            let mut out = Vec::new();
            if gz.read_to_end(&mut out).is_err() {
                continue;
            }
            out
        } else {
            raw
        };
        if let Ok(rep) = parse_nzb(&xml_bytes, true) {
            if !rep.document.files.is_empty() {
                return Some(rep.document);
            }
        }
    }
    None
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
            pp: parts[1].parse::<i32>().ok().and_then(PostProcessLevel::from_i32),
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
                pp: parts[1].parse::<i32>().ok().and_then(PostProcessLevel::from_i32),
                priority: parts[2].parse::<i32>().ok().and_then(Priority::from_i32),
                script: (!parts[3].is_empty() && parts[3] != "Default")
                    .then(|| parts[3].to_string()),
                enabled: parts.get(6).map(|s| parse_ini_bool(s)).unwrap_or(true),
            });
        }
    }
    None
}

fn parse_size_or_bps(s: &str) -> u64 {
    let t = s.trim().to_ascii_uppercase();
    for (suf, mult) in [
        ("G", 1024u64 * 1024 * 1024),
        ("M", 1024u64 * 1024),
        ("K", 1024u64),
    ] {
        if let Some(n) = t.strip_suffix(suf) {
            if let Ok(v) = n.trim().parse::<f64>() {
                return (v * mult as f64).round().max(0.0) as u64;
            }
        }
    }
    t.parse::<u64>().unwrap_or(0)
}

fn parse_legacy_schedule(idx: usize, line: &str) -> Option<ScheduleItem> {
    // Format: `minute hour days action [arg]` e.g. `0 23 * speedlimit 500K` or `30 8 12345 pause`
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 4 {
        return None;
    }
    let minute: u8 = parts[0].parse().ok()?;
    let hour: u8 = parts[1].parse().ok()?;
    let days: Vec<u8> = if parts[2] == "*" {
        Vec::new()
    } else {
        parts[2]
            .chars()
            .filter_map(|c| c.to_digit(10).map(|d| d as u8))
            .filter(|&d| (1..=7).contains(&d))
            .collect()
    };
    let arg = parts.get(4).copied().unwrap_or("");
    let action = match parts[3].to_ascii_lowercase().as_str() {
        "pause" => ScheduleAction::PauseDownload,
        "resume" => ScheduleAction::ResumeDownload,
        "pause_post" => ScheduleAction::PausePostProc,
        "resume_post" => ScheduleAction::ResumePostProc,
        "speedlimit" => ScheduleAction::SpeedLimit {
            bps: parse_size_or_bps(arg),
        },
        "enable_server" => ScheduleAction::EnableServer {
            server: arg.to_string(),
        },
        "disable_server" => ScheduleAction::DisableServer {
            server: arg.to_string(),
        },
        "scan_folder" => ScheduleAction::ScanWatchDir,
        "rss_scan" => ScheduleAction::ReadRss,
        "backup" => ScheduleAction::Backup,
        "purge_history" => ScheduleAction::PurgeHistory,
        "reset_quota" => ScheduleAction::ResetQuota,
        _ => return None,
    };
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
    matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on")
}

