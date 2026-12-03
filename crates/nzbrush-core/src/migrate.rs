use crate::config::{
    CategoryConfig, Config, NotificationChannel, NotificationChannelKind, NotifyEvent,
    PostProcessLevel, Priority, RssFeedConfig, RssFilterAction, RssFilterRule, ScheduleAction,
    ScheduleItem, ServerConfig, SmtpTlsMode, TlsVerifyLevel,
};
use crate::error::Result;
use crate::nzb::{parse_nzb, NzbDocument};
use crate::state::{HistoryRecord, JobRecord, JobSource, JobStatus, SegmentState, StateStore};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek, SeekFrom};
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
        let status_opt = item.get("status").and_then(|v| v.as_str());
        let priority = parse_json_priority(item.get("priority")).unwrap_or(Priority::Normal);
        let pp_level = parse_json_pp(item.get("pp").or_else(|| item.get("unpackopts")))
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

        let legacy_progress = candidate_dir
            .as_deref()
            .and_then(load_legacy_job_progress);

        let status_str = status_opt
            .or_else(|| legacy_progress.as_ref().and_then(|p| p.status.as_deref()))
            .unwrap_or("Paused");
        let paused = status_str.eq_ignore_ascii_case("paused");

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
        let mut job = JobRecord {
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
            work_dir: work_dir.clone(),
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

        if let Some(ref progress) = legacy_progress {
            let inherited_bytes = reconcile_migrated_job_progress(
                store,
                &job.nzo_id,
                &work_dir,
                &nzb,
                progress,
            )?;
            if inherited_bytes > 0 {
                job.bytes_downloaded = inherited_bytes.min(job.bytes_total);
                store.update_job(&job)?;
            }
        }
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

fn parse_json_priority(val: Option<&serde_json::Value>) -> Option<Priority> {
    let v = val?;
    if let Some(n) = v.as_i64() {
        return Priority::from_i32(n as i32);
    }
    let s = v.as_str()?.trim();
    if let Ok(n) = s.parse::<i32>() {
        return Priority::from_i32(n);
    }
    match s.to_ascii_lowercase().as_str() {
        "force" => Some(Priority::Force),
        "high" => Some(Priority::High),
        "normal" => Some(Priority::Normal),
        "low" => Some(Priority::Low),
        "paused" => Some(Priority::Paused),
        "duplicate" => Some(Priority::Duplicate),
        "stop" => Some(Priority::Stop),
        _ => None,
    }
}

fn parse_json_pp(val: Option<&serde_json::Value>) -> Option<PostProcessLevel> {
    let v = val?;
    if let Some(n) = v.as_i64() {
        return PostProcessLevel::from_i32(n as i32);
    }
    let s = v.as_str()?.trim();
    if let Ok(n) = s.parse::<i32>() {
        return PostProcessLevel::from_i32(n);
    }
    match s.to_ascii_uppercase().as_str() {
        "D" | "DELETE" => Some(PostProcessLevel::Delete),
        "U" | "UNPACK" => Some(PostProcessLevel::Unpack),
        "R" | "REPAIR" => Some(PostProcessLevel::Repair),
        "-" | "DOWNLOAD" | "NONE" => Some(PostProcessLevel::Download),
        _ => None,
    }
}

fn normalize_mid(mid: &str) -> &str {
    mid.trim().trim_matches(|c| c == '<' || c == '>')
}

// ---------------------------------------------------------------------------
// Self-contained pure-Rust Python Pickle (protocols 2–5) value reader
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct NodeId(usize);

#[derive(Debug, Clone)]
#[allow(dead_code)]
enum PickleNode {
    None,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Bytes(Vec<u8>),
    List(Vec<NodeId>),
    Tuple(Vec<NodeId>),
    Set(Vec<NodeId>),
    Dict(Vec<(NodeId, NodeId)>),
    Global,
    Object { state: HashMap<String, NodeId> },
}

#[derive(Debug, Default)]
struct PickleArena {
    nodes: Vec<PickleNode>,
}

impl PickleArena {
    fn alloc(&mut self, node: PickleNode) -> NodeId {
        let id = NodeId(self.nodes.len());
        self.nodes.push(node);
        id
    }

    fn get(&self, id: NodeId) -> Option<&PickleNode> {
        self.nodes.get(id.0)
    }

    fn get_mut(&mut self, id: NodeId) -> Option<&mut PickleNode> {
        self.nodes.get_mut(id.0)
    }

    fn as_str(&self, id: NodeId) -> Option<&str> {
        match self.get(id)? {
            PickleNode::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_u64(&self, id: NodeId) -> Option<u64> {
        match self.get(id)? {
            PickleNode::Int(v) if *v >= 0 => Some(*v as u64),
            _ => None,
        }
    }

    fn as_u32(&self, id: NodeId) -> Option<u32> {
        self.as_u64(id).and_then(|v| u32::try_from(v).ok())
    }

    fn as_bool(&self, id: NodeId) -> Option<bool> {
        match self.get(id)? {
            PickleNode::Bool(b) => Some(*b),
            PickleNode::Int(v) => Some(*v != 0),
            _ => None,
        }
    }

    fn field(&self, id: NodeId, key: &str) -> Option<NodeId> {
        match self.get(id)? {
            PickleNode::Object { state } => state.get(key).copied(),
            PickleNode::Dict(pairs) => pairs.iter().rev().find_map(|(k, v)| {
                if self.as_str(*k) == Some(key) {
                    Some(*v)
                } else {
                    None
                }
            }),
            _ => None,
        }
    }

    fn collection_items(&self, id: NodeId) -> Vec<NodeId> {
        match self.get(id) {
            Some(PickleNode::List(items))
            | Some(PickleNode::Tuple(items))
            | Some(PickleNode::Set(items)) => items.clone(),
            Some(PickleNode::Dict(pairs)) => pairs.iter().map(|(_, v)| *v).collect(),
            _ => Vec::new(),
        }
    }
}

fn decode_pickle_signed_le(bytes: &[u8]) -> i64 {
    if bytes.is_empty() {
        return 0;
    }
    let neg = (bytes[bytes.len() - 1] & 0x80) != 0;
    let sign_byte = if neg { 0xFFu8 } else { 0x00u8 };
    if bytes.len() <= 8 {
        let mut buf = [sign_byte; 8];
        buf[..bytes.len()].copy_from_slice(bytes);
        i64::from_le_bytes(buf)
    } else if bytes[8..].iter().all(|&b| b == sign_byte) {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&bytes[..8]);
        i64::from_le_bytes(buf)
    } else if neg {
        i64::MIN
    } else {
        i64::MAX
    }
}

fn read_exact_slice<'a>(data: &'a [u8], pos: &mut usize, len: usize) -> Option<&'a [u8]> {
    let end = pos.checked_add(len)?;
    if end > data.len() {
        return None;
    }
    let slice = &data[*pos..end];
    *pos = end;
    Some(slice)
}

fn read_u8(data: &[u8], pos: &mut usize) -> Option<u8> {
    let b = *data.get(*pos)?;
    *pos += 1;
    Some(b)
}

fn read_u16_le(data: &[u8], pos: &mut usize) -> Option<u16> {
    let s = read_exact_slice(data, pos, 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_i32_le(data: &[u8], pos: &mut usize) -> Option<i32> {
    let s = read_exact_slice(data, pos, 4)?;
    Some(i32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u32_le(data: &[u8], pos: &mut usize) -> Option<u32> {
    let s = read_exact_slice(data, pos, 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(data: &[u8], pos: &mut usize) -> Option<u64> {
    let s = read_exact_slice(data, pos, 8)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_f64_be(data: &[u8], pos: &mut usize) -> Option<f64> {
    let s = read_exact_slice(data, pos, 8)?;
    Some(f64::from_be_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_line_slice<'a>(data: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let start = *pos;
    let rel = data[start..].iter().position(|&b| b == b'\n')?;
    *pos = start + rel + 1;
    Some(&data[start..start + rel])
}

fn merge_state_dict(arena: &mut PickleArena, obj_id: NodeId, dict_id: NodeId) {
    let pairs = match arena.get(dict_id) {
        Some(PickleNode::Dict(pairs)) => pairs.clone(),
        _ => return,
    };
    let mut entries: Vec<(String, NodeId)> = Vec::with_capacity(pairs.len());
    for (k_id, v_id) in pairs {
        if let Some(k) = arena.as_str(k_id) {
            entries.push((k.to_string(), v_id));
        }
    }
    if let Some(PickleNode::Object { state }) = arena.get_mut(obj_id) {
        for (k, v) in entries {
            state.insert(k, v);
        }
    }
}

/// Decode a Python Pickle byte stream (protocols 2–5) into an arena without instantiating
/// external types or executing arbitrary callables.
fn decode_pickle(data: &[u8]) -> Option<(PickleArena, NodeId)> {
    const MAX_OPS: usize = 2_000_000;
    let mut arena = PickleArena::default();
    let mut stack: Vec<NodeId> = Vec::with_capacity(64);
    let mut marks: Vec<usize> = Vec::with_capacity(16);
    let mut memo: HashMap<u32, NodeId> = HashMap::new();
    let mut pos = 0usize;
    let mut ops = 0usize;

    while pos < data.len() {
        ops += 1;
        if ops > MAX_OPS {
            return None;
        }
        let op = read_u8(data, &mut pos)?;
        match op {
            // PROTO
            0x80 => {
                let _ver = read_u8(data, &mut pos)?;
            }
            // FRAME (protocol 4+)
            0x95 => {
                let _frame_len = read_u64_le(data, &mut pos)?;
            }
            // STOP '.'
            0x2e => {
                let root = stack.pop()?;
                return Some((arena, root));
            }
            // MARK '('
            0x28 => {
                marks.push(stack.len());
            }
            // POP '0'
            0x30 => {
                if let Some(&m) = marks.last() {
                    if stack.len() == m {
                        marks.pop();
                        continue;
                    }
                }
                stack.pop()?;
            }
            // POP_MARK '1'
            0x31 => {
                let m = marks.pop()?;
                stack.truncate(m);
            }
            // DUP '2'
            0x32 => {
                let top = *stack.last()?;
                stack.push(top);
            }
            // NONE 'N'
            0x4e => {
                let id = arena.alloc(PickleNode::None);
                stack.push(id);
            }
            // NEWTRUE
            0x88 => {
                let id = arena.alloc(PickleNode::Bool(true));
                stack.push(id);
            }
            // NEWFALSE
            0x89 => {
                let id = arena.alloc(PickleNode::Bool(false));
                stack.push(id);
            }
            // BININT1 'K'
            0x4b => {
                let v = read_u8(data, &mut pos)? as i64;
                let id = arena.alloc(PickleNode::Int(v));
                stack.push(id);
            }
            // BININT2 'M'
            0x4d => {
                let v = read_u16_le(data, &mut pos)? as i64;
                let id = arena.alloc(PickleNode::Int(v));
                stack.push(id);
            }
            // BININT 'J'
            0x4a => {
                let v = read_i32_le(data, &mut pos)? as i64;
                let id = arena.alloc(PickleNode::Int(v));
                stack.push(id);
            }
            // LONG1
            0x8a => {
                let n = read_u8(data, &mut pos)? as usize;
                let slice = read_exact_slice(data, &mut pos, n)?;
                let id = arena.alloc(PickleNode::Int(decode_pickle_signed_le(slice)));
                stack.push(id);
            }
            // LONG4
            0x8b => {
                let raw_n = read_i32_le(data, &mut pos)?;
                let n = usize::try_from(raw_n).ok()?;
                let slice = read_exact_slice(data, &mut pos, n)?;
                let id = arena.alloc(PickleNode::Int(decode_pickle_signed_le(slice)));
                stack.push(id);
            }
            // BINFLOAT 'G'
            0x47 => {
                let v = read_f64_be(data, &mut pos)?;
                let id = arena.alloc(PickleNode::Float(v));
                stack.push(id);
            }
            // SHORT_BINUNICODE
            0x8c => {
                let n = read_u8(data, &mut pos)? as usize;
                let slice = read_exact_slice(data, &mut pos, n)?;
                let s = String::from_utf8_lossy(slice).into_owned();
                let id = arena.alloc(PickleNode::Str(s));
                stack.push(id);
            }
            // BINUNICODE 'X'
            0x58 => {
                let n = read_u32_le(data, &mut pos)? as usize;
                let slice = read_exact_slice(data, &mut pos, n)?;
                let s = String::from_utf8_lossy(slice).into_owned();
                let id = arena.alloc(PickleNode::Str(s));
                stack.push(id);
            }
            // BINUNICODE8
            0x8d => {
                let n = usize::try_from(read_u64_le(data, &mut pos)?).ok()?;
                let slice = read_exact_slice(data, &mut pos, n)?;
                let s = String::from_utf8_lossy(slice).into_owned();
                let id = arena.alloc(PickleNode::Str(s));
                stack.push(id);
            }
            // SHORT_BINSTRING 'U'
            0x55 => {
                let n = read_u8(data, &mut pos)? as usize;
                let slice = read_exact_slice(data, &mut pos, n)?;
                let s = String::from_utf8_lossy(slice).into_owned();
                let id = arena.alloc(PickleNode::Str(s));
                stack.push(id);
            }
            // BINSTRING 'T'
            0x54 => {
                let raw_n = read_i32_le(data, &mut pos)?;
                let n = usize::try_from(raw_n).ok()?;
                let slice = read_exact_slice(data, &mut pos, n)?;
                let s = String::from_utf8_lossy(slice).into_owned();
                let id = arena.alloc(PickleNode::Str(s));
                stack.push(id);
            }
            // SHORT_BINBYTES 'C'
            0x43 => {
                let n = read_u8(data, &mut pos)? as usize;
                let slice = read_exact_slice(data, &mut pos, n)?;
                let id = arena.alloc(PickleNode::Bytes(slice.to_vec()));
                stack.push(id);
            }
            // BINBYTES 'B'
            0x42 => {
                let n = read_u32_le(data, &mut pos)? as usize;
                let slice = read_exact_slice(data, &mut pos, n)?;
                let id = arena.alloc(PickleNode::Bytes(slice.to_vec()));
                stack.push(id);
            }
            // BINBYTES8
            0x8e => {
                let n = usize::try_from(read_u64_le(data, &mut pos)?).ok()?;
                let slice = read_exact_slice(data, &mut pos, n)?;
                let id = arena.alloc(PickleNode::Bytes(slice.to_vec()));
                stack.push(id);
            }
            // EMPTY_LIST ']'
            0x5d => {
                let id = arena.alloc(PickleNode::List(Vec::new()));
                stack.push(id);
            }
            // LIST 'l'
            0x6c => {
                let m = marks.pop()?;
                let items: Vec<NodeId> = stack.drain(m..).collect();
                let id = arena.alloc(PickleNode::List(items));
                stack.push(id);
            }
            // APPEND 'a'
            0x61 => {
                let item = stack.pop()?;
                let list_id = *stack.last()?;
                if let Some(PickleNode::List(items)) = arena.get_mut(list_id) {
                    items.push(item);
                }
            }
            // APPENDS 'e'
            0x65 => {
                let m = marks.pop()?;
                let new_items: Vec<NodeId> = stack.drain(m..).collect();
                let list_id = *stack.last()?;
                if let Some(PickleNode::List(items)) = arena.get_mut(list_id) {
                    items.extend(new_items);
                }
            }
            // EMPTY_TUPLE ')'
            0x29 => {
                let id = arena.alloc(PickleNode::Tuple(Vec::new()));
                stack.push(id);
            }
            // TUPLE 't'
            0x74 => {
                let m = marks.pop()?;
                let items: Vec<NodeId> = stack.drain(m..).collect();
                let id = arena.alloc(PickleNode::Tuple(items));
                stack.push(id);
            }
            // TUPLE1
            0x85 => {
                let a = stack.pop()?;
                let id = arena.alloc(PickleNode::Tuple(vec![a]));
                stack.push(id);
            }
            // TUPLE2
            0x86 => {
                let b = stack.pop()?;
                let a = stack.pop()?;
                let id = arena.alloc(PickleNode::Tuple(vec![a, b]));
                stack.push(id);
            }
            // TUPLE3
            0x87 => {
                let c = stack.pop()?;
                let b = stack.pop()?;
                let a = stack.pop()?;
                let id = arena.alloc(PickleNode::Tuple(vec![a, b, c]));
                stack.push(id);
            }
            // EMPTY_DICT '}'
            0x7d => {
                let id = arena.alloc(PickleNode::Dict(Vec::new()));
                stack.push(id);
            }
            // DICT 'd'
            0x64 => {
                let m = marks.pop()?;
                let flat: Vec<NodeId> = stack.drain(m..).collect();
                let mut pairs = Vec::with_capacity(flat.len() / 2);
                for &[k, v] in flat.as_chunks::<2>().0 {
                    pairs.push((k, v));
                }
                let id = arena.alloc(PickleNode::Dict(pairs));
                stack.push(id);
            }
            // SETITEM 's'
            0x73 => {
                let v = stack.pop()?;
                let k = stack.pop()?;
                let dict_id = *stack.last()?;
                if let Some(PickleNode::Dict(pairs)) = arena.get_mut(dict_id) {
                    pairs.push((k, v));
                }
            }
            // SETITEMS 'u'
            0x75 => {
                let m = marks.pop()?;
                let flat: Vec<NodeId> = stack.drain(m..).collect();
                let dict_id = *stack.last()?;
                if let Some(PickleNode::Dict(pairs)) = arena.get_mut(dict_id) {
                    for &[k, v] in flat.as_chunks::<2>().0 {
                        pairs.push((k, v));
                    }
                }
            }
            // EMPTY_SET
            0x8f => {
                let id = arena.alloc(PickleNode::Set(Vec::new()));
                stack.push(id);
            }
            // ADDITEMS
            0x90 => {
                let m = marks.pop()?;
                let new_items: Vec<NodeId> = stack.drain(m..).collect();
                let set_id = *stack.last()?;
                if let Some(PickleNode::Set(items)) = arena.get_mut(set_id) {
                    items.extend(new_items);
                }
            }
            // FROZENSET
            0x91 => {
                let m = marks.pop()?;
                let items: Vec<NodeId> = stack.drain(m..).collect();
                let id = arena.alloc(PickleNode::Set(items));
                stack.push(id);
            }
            // MEMOIZE
            0x94 => {
                let top = *stack.last()?;
                let idx = memo.len() as u32;
                memo.insert(idx, top);
            }
            // BINPUT 'q'
            0x71 => {
                let idx = read_u8(data, &mut pos)? as u32;
                let top = *stack.last()?;
                memo.insert(idx, top);
            }
            // LONG_BINPUT 'r'
            0x72 => {
                let idx = read_u32_le(data, &mut pos)?;
                let top = *stack.last()?;
                memo.insert(idx, top);
            }
            // BINGET 'h'
            0x68 => {
                let idx = read_u8(data, &mut pos)? as u32;
                let id = *memo.get(&idx)?;
                stack.push(id);
            }
            // LONG_BINGET 'j'
            0x6a => {
                let idx = read_u32_le(data, &mut pos)?;
                let id = *memo.get(&idx)?;
                stack.push(id);
            }
            // STACK_GLOBAL
            0x93 => {
                let _name = stack.pop()?;
                let _module = stack.pop()?;
                let id = arena.alloc(PickleNode::Global);
                stack.push(id);
            }
            // GLOBAL 'c'
            0x63 => {
                let _module = read_line_slice(data, &mut pos)?;
                let _name = read_line_slice(data, &mut pos)?;
                let id = arena.alloc(PickleNode::Global);
                stack.push(id);
            }
            // NEWOBJ
            0x81 => {
                let _args = stack.pop()?;
                let _cls = stack.pop()?;
                let id = arena.alloc(PickleNode::Object {
                    state: HashMap::new(),
                });
                stack.push(id);
            }
            // NEWOBJ_EX
            0x92 => {
                let _kwargs = stack.pop()?;
                let _args = stack.pop()?;
                let _cls = stack.pop()?;
                let id = arena.alloc(PickleNode::Object {
                    state: HashMap::new(),
                });
                stack.push(id);
            }
            // REDUCE 'R'
            0x52 => {
                let _args = stack.pop()?;
                let _callable = stack.pop()?;
                let id = arena.alloc(PickleNode::Object {
                    state: HashMap::new(),
                });
                stack.push(id);
            }
            // BUILD 'b'
            0x62 => {
                let state_id = stack.pop()?;
                let obj_id = *stack.last()?;
                match arena.get(state_id).cloned() {
                    Some(PickleNode::Dict(_)) => {
                        merge_state_dict(&mut arena, obj_id, state_id);
                    }
                    Some(PickleNode::Tuple(parts)) => {
                        for part_id in parts {
                            merge_state_dict(&mut arena, obj_id, part_id);
                        }
                    }
                    _ => {}
                }
            }
            // Unsupported opcode
            _ => return None,
        }
    }

    None
}

// ---------------------------------------------------------------------------
// Legacy job progress extraction & partial-download reconciliation
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct LegacyArticleProgress {
    message_id: String,
    decoded: bool,
    on_disk: bool,
    failed: bool,
    data_begin: Option<u64>,
    data_size: Option<u64>,
    crc32: Option<u32>,
}

#[derive(Debug, Default)]
struct LegacyFileProgress {
    filename: String,
    file_size: Option<u64>,
    decodetable: Vec<LegacyArticleProgress>,
    articles: Vec<LegacyArticleProgress>,
}

#[derive(Debug, Default)]
struct LegacyJobProgress {
    #[allow(dead_code)]
    bytes_downloaded: Option<u64>,
    status: Option<String>,
    first_articles: HashSet<String>,
    files: Vec<LegacyFileProgress>,
    finished_files: Vec<LegacyFileProgress>,
}

fn find_legacy_admin_file(job_dir: &Path, suffix: &str) -> Option<PathBuf> {
    let admin_dir = std::fs::read_dir(job_dir).ok()?.flatten().find_map(|e| {
        let p = e.path();
        if p.is_dir() && e.file_name().to_string_lossy().eq_ignore_ascii_case("__admin__") {
            Some(p)
        } else {
            None
        }
    })?;
    let suffix_lower = suffix.to_ascii_lowercase();
    let mut matches: Vec<PathBuf> = std::fs::read_dir(admin_dir)
        .ok()?
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            if p.is_file()
                && e.file_name()
                    .to_string_lossy()
                    .to_ascii_lowercase()
                    .ends_with(&suffix_lower)
            {
                Some(p)
            } else {
                None
            }
        })
        .collect();
    matches.sort();
    matches.into_iter().next()
}

fn extract_article_progress(arena: &PickleArena, id: NodeId) -> Option<LegacyArticleProgress> {
    let mid_raw = arena.field(id, "article").and_then(|v| arena.as_str(v))?;
    let message_id = normalize_mid(mid_raw).to_string();
    if message_id.is_empty() {
        return None;
    }
    let decoded = arena
        .field(id, "decoded")
        .and_then(|v| arena.as_bool(v))
        .unwrap_or(false);
    let on_disk = arena
        .field(id, "on_disk")
        .and_then(|v| arena.as_bool(v))
        .unwrap_or(false);
    let failed = arena
        .field(id, "failed")
        .and_then(|v| arena.as_bool(v))
        .unwrap_or(false);
    let data_begin = arena.field(id, "data_begin").and_then(|v| arena.as_u64(v));
    let data_size = arena
        .field(id, "data_size")
        .and_then(|v| arena.as_u64(v))
        .or_else(|| arena.field(id, "decoded_size").and_then(|v| arena.as_u64(v)));
    let crc32 = arena.field(id, "crc32").and_then(|v| arena.as_u32(v));

    Some(LegacyArticleProgress {
        message_id,
        decoded,
        on_disk,
        failed,
        data_begin,
        data_size,
        crc32,
    })
}

fn extract_file_progress(arena: &PickleArena, id: NodeId) -> Option<LegacyFileProgress> {
    let filename = arena
        .field(id, "filename")
        .and_then(|v| arena.as_str(v))
        .unwrap_or("")
        .to_string();
    let file_size = arena.field(id, "file_size").and_then(|v| arena.as_u64(v));
    let decodetable: Vec<LegacyArticleProgress> = arena
        .field(id, "decodetable")
        .map(|cid| {
            arena
                .collection_items(cid)
                .into_iter()
                .filter_map(|aid| extract_article_progress(arena, aid))
                .collect()
        })
        .unwrap_or_default();
    let articles: Vec<LegacyArticleProgress> = arena
        .field(id, "articles")
        .map(|cid| {
            arena
                .collection_items(cid)
                .into_iter()
                .filter_map(|aid| extract_article_progress(arena, aid))
                .collect()
        })
        .unwrap_or_default();

    if filename.is_empty() && decodetable.is_empty() && articles.is_empty() {
        return None;
    }

    Some(LegacyFileProgress {
        filename,
        file_size,
        decodetable,
        articles,
    })
}

fn load_legacy_job_progress(job_dir: &Path) -> Option<LegacyJobProgress> {
    let data_path = find_legacy_admin_file(job_dir, "_nzo_data")?;
    let raw = std::fs::read(data_path).ok()?;
    let (arena, root) = decode_pickle(&raw)?;

    let bytes_downloaded = arena
        .field(root, "bytes_downloaded")
        .and_then(|v| arena.as_u64(v));
    let status = arena
        .field(root, "status")
        .and_then(|v| arena.as_str(v))
        .map(String::from);

    let mut first_articles = HashSet::new();
    if let Some(fa_id) = arena.field(root, "first_articles") {
        for item_id in arena.collection_items(fa_id) {
            if let Some(art) = extract_article_progress(&arena, item_id) {
                first_articles.insert(art.message_id);
            } else if let Some(s) = arena.as_str(item_id) {
                let norm = normalize_mid(s);
                if !norm.is_empty() {
                    first_articles.insert(norm.to_string());
                }
            }
        }
    }

    let files = arena
        .field(root, "files")
        .map(|cid| {
            arena
                .collection_items(cid)
                .into_iter()
                .filter_map(|fid| extract_file_progress(&arena, fid))
                .collect()
        })
        .unwrap_or_default();

    let finished_files = arena
        .field(root, "finished_files")
        .map(|cid| {
            arena
                .collection_items(cid)
                .into_iter()
                .filter_map(|fid| extract_file_progress(&arena, fid))
                .collect()
        })
        .unwrap_or_default();

    Some(LegacyJobProgress {
        bytes_downloaded,
        status,
        first_articles,
        files,
        finished_files,
    })
}

fn match_legacy_file<'a>(
    candidates: &'a [LegacyFileProgress],
    nzb_filename: &str,
    nzb_mids: &HashSet<&str>,
) -> Option<&'a LegacyFileProgress> {
    let nzb_sanitized = crate::nzb::sanitize_filename(nzb_filename);
    // 1. Exact or case-insensitive filename match
    if let Some(f) = candidates.iter().find(|lf| {
        !lf.filename.is_empty()
            && (lf.filename == nzb_filename
                || lf.filename.eq_ignore_ascii_case(nzb_filename)
                || crate::nzb::sanitize_filename(&lf.filename).eq_ignore_ascii_case(&nzb_sanitized))
    }) {
        return Some(f);
    }
    // 2. Fallback: match by overlapping article message-id
    candidates.iter().find(|lf| {
        lf.decodetable
            .iter()
            .chain(lf.articles.iter())
            .any(|a| nzb_mids.contains(a.message_id.as_str()))
    })
}

fn read_disk_chunk_crc32(file: &mut std::fs::File, offset: u64, len: u64) -> Option<u32> {
    let len_usize = usize::try_from(len).ok()?;
    file.seek(SeekFrom::Start(offset)).ok()?;
    let mut hasher = crc32fast::Hasher::new();
    let mut remaining = len_usize;
    let mut buf = [0u8; 64 * 1024];
    while remaining > 0 {
        let take = remaining.min(buf.len());
        file.read_exact(&mut buf[..take]).ok()?;
        hasher.update(&buf[..take]);
        remaining -= take;
    }
    Some(hasher.finalize())
}

fn mark_finished_file_from_disk(
    store: &StateStore,
    nzo_id: &str,
    file_index: usize,
    nzb_file: &crate::nzb::NzbFile,
    disk_path: &Path,
    disk_len: u64,
    legacy_meta: Option<&LegacyFileProgress>,
) -> Result<bool> {
    if disk_len == 0 || nzb_file.segments.is_empty() {
        return Ok(false);
    }
    let Ok(mut disk_file) = std::fs::File::open(disk_path) else {
        return Ok(false);
    };

    // Prefer exact decodetable offsets if every segment is covered on disk
    if let Some(lf) = legacy_meta {
        if !lf.decodetable.is_empty() {
            let dt_map: HashMap<&str, &LegacyArticleProgress> = lf
                .decodetable
                .iter()
                .map(|a| (a.message_id.as_str(), a))
                .collect();
            let mut exact_records = Vec::with_capacity(nzb_file.segments.len());
            let mut all_valid = true;
            for seg in &nzb_file.segments {
                let mid = normalize_mid(&seg.message_id);
                match dt_map.get(mid) {
                    Some(art)
                        if !art.failed
                            && art.data_begin.is_some()
                            && art.data_size.is_some() =>
                    {
                        let off = art.data_begin.unwrap();
                        let len = art.data_size.unwrap();
                        if off.saturating_add(len) > disk_len {
                            all_valid = false;
                            break;
                        }
                        let crc = match art.crc32.or_else(|| read_disk_chunk_crc32(&mut disk_file, off, len)) {
                            Some(c) => c,
                            None => {
                                all_valid = false;
                                break;
                            }
                        };
                        exact_records.push((seg.number, off, len, crc));
                    }
                    _ => {
                        all_valid = false;
                        break;
                    }
                }
            }
            if all_valid && exact_records.len() == nzb_file.segments.len() {
                for (seg_num, off, len, crc) in exact_records {
                    store.mark_segment_verified(nzo_id, file_index, seg_num, off, len, crc)?;
                }
                store.update_job_file_meta(nzo_id, file_index, Some(disk_len), None, true)?;
                return Ok(true);
            }
        }
    }

    // Partition [0, disk_len) contiguously across the NZB segments and compute real on-disk CRC32s
    let total_segs = nzb_file.segments.len() as u64;
    let base_chunk = disk_len / total_segs;
    let mut cursor = 0u64;
    for (idx, seg) in nzb_file.segments.iter().enumerate() {
        let len = if idx + 1 == nzb_file.segments.len() {
            disk_len.saturating_sub(cursor)
        } else {
            base_chunk
        };
        let Some(crc) = read_disk_chunk_crc32(&mut disk_file, cursor, len) else {
            return Ok(false);
        };
        store.mark_segment_verified(nzo_id, file_index, seg.number, cursor, len, crc)?;
        cursor = cursor.saturating_add(len);
    }
    store.update_job_file_meta(nzo_id, file_index, Some(disk_len), None, true)?;
    Ok(true)
}

/// Reconcile legacy job progress metadata and copied partial files against freshly inserted
/// SQLite `job_files` / `job_segments`, returning total verified declared bytes.
fn reconcile_migrated_job_progress(
    store: &StateStore,
    nzo_id: &str,
    work_dir: &Path,
    nzb: &NzbDocument,
    progress: &LegacyJobProgress,
) -> Result<u64> {
    let mut total_verified_bytes = 0u64;

    for (fidx, nzb_file) in nzb.files.iter().enumerate() {
        let nzb_mids: HashSet<&str> = nzb_file
            .segments
            .iter()
            .map(|s| normalize_mid(&s.message_id))
            .collect();

        let matched_active = match_legacy_file(&progress.files, &nzb_file.filename, &nzb_mids);
        let matched_finished =
            match_legacy_file(&progress.finished_files, &nzb_file.filename, &nzb_mids);

        // Locate copied payload file on disk, normalizing filename to match NZB entry if needed
        let mut disk_path = work_dir.join(&nzb_file.filename);
        if !disk_path.is_file() {
            if let Some(lf) = matched_active.or(matched_finished) {
                if !lf.filename.is_empty() {
                    let alt = work_dir.join(&lf.filename);
                    if alt.is_file() && std::fs::rename(&alt, &disk_path).is_err() {
                        disk_path = alt;
                    }
                }
            }
        }
        let disk_len = std::fs::metadata(&disk_path)
            .ok()
            .filter(|m| m.is_file())
            .map(|m| m.len())
            .unwrap_or(0);

        // Case A: File is NOT in active `files` (already finished before shutdown) and exists on disk
        if matched_active.is_none() {
            if disk_len > 0
                && mark_finished_file_from_disk(
                    store,
                    nzo_id,
                    fidx,
                    nzb_file,
                    &disk_path,
                    disk_len,
                    matched_finished,
                )?
            {
                total_verified_bytes += nzb_file.declared_bytes();
            }
            continue;
        }

        // Case B: File IS in active `files`
        let lfile = matched_active.unwrap();
        let first_seg_unstarted = nzb_file
            .segments
            .first()
            .map(|s| progress.first_articles.contains(normalize_mid(&s.message_id)))
            .unwrap_or(false);
        if first_seg_unstarted || disk_len == 0 {
            continue;
        }

        let mut dt_by_mid: HashMap<&str, &LegacyArticleProgress> = HashMap::new();
        for art in &lfile.decodetable {
            dt_by_mid.insert(art.message_id.as_str(), art);
        }
        let mut articles_by_mid: HashMap<&str, &LegacyArticleProgress> = HashMap::new();
        let mut pending_mids: HashSet<&str> = HashSet::new();
        for art in &lfile.articles {
            articles_by_mid.insert(art.message_id.as_str(), art);
            if !(art.decoded || art.on_disk) {
                pending_mids.insert(art.message_id.as_str());
            }
        }

        let mut disk_file = std::fs::File::open(&disk_path).ok();
        let mut verified_segs = 0usize;
        let mut file_verified_bytes = 0u64;

        for seg in &nzb_file.segments {
            let mid = normalize_mid(&seg.message_id);
            let completed_art = if !dt_by_mid.is_empty() {
                dt_by_mid
                    .get(mid)
                    .copied()
                    .filter(|a| (a.on_disk || a.decoded) && !a.failed)
            } else if !pending_mids.contains(mid) {
                articles_by_mid.get(mid).copied()
            } else {
                None
            };

            let is_completed_without_dt = dt_by_mid.is_empty() && !pending_mids.contains(mid);

            if let Some(art) = completed_art {
                if let (Some(begin), Some(size)) = (art.data_begin, art.data_size) {
                    if begin.saturating_add(size) <= disk_len {
                        let crc = art.crc32.or_else(|| {
                            disk_file
                                .as_mut()
                                .and_then(|f| read_disk_chunk_crc32(f, begin, size))
                        });
                        if let Some(crc32) = crc {
                            store.mark_segment_verified(
                                nzo_id,
                                fidx,
                                seg.number,
                                begin,
                                size,
                                crc32,
                            )?;
                            verified_segs += 1;
                            file_verified_bytes += seg.bytes;
                        }
                    }
                } else {
                    store.mark_segment_state(
                        nzo_id,
                        fidx,
                        seg.number,
                        SegmentState::Verified,
                        0,
                    )?;
                    verified_segs += 1;
                    file_verified_bytes += seg.bytes;
                }
            } else if is_completed_without_dt {
                store.mark_segment_state(nzo_id, fidx, seg.number, SegmentState::Verified, 0)?;
                verified_segs += 1;
                file_verified_bytes += seg.bytes;
            }
        }

        if verified_segs > 0 {
            let actual_total = lfile.file_size.filter(|&s| s > 0).or(Some(disk_len));
            let all_done = verified_segs == nzb_file.segments.len();
            store.update_job_file_meta(nzo_id, fidx, actual_total, None, all_done)?;
            total_verified_bytes += file_verified_bytes.min(nzb_file.declared_bytes());
        }
    }

    Ok(total_verified_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{FileAssembler, StorageMetrics};
    use std::sync::Arc;
    use tempfile::tempdir;

    // Minimal protocol-4/5 pickle encoder helpers for self-contained unit tests
    fn p_str(out: &mut Vec<u8>, s: &str) {
        let b = s.as_bytes();
        if b.len() <= 255 {
            out.push(0x8c); // SHORT_BINUNICODE
            out.push(b.len() as u8);
        } else {
            out.push(0x58); // BINUNICODE
            out.extend_from_slice(&(b.len() as u32).to_le_bytes());
        }
        out.extend_from_slice(b);
    }

    fn p_int(out: &mut Vec<u8>, v: i64) {
        if (0..=255).contains(&v) {
            out.push(0x4b); // BININT1
            out.push(v as u8);
        } else if (0..=65535).contains(&v) {
            out.push(0x4d); // BININT2
            out.extend_from_slice(&(v as u16).to_le_bytes());
        } else if let Ok(i32v) = i32::try_from(v) {
            out.push(0x4a); // BININT
            out.extend_from_slice(&i32v.to_le_bytes());
        } else {
            // LONG1 with 5..8 signed LE bytes
            let bytes = v.to_le_bytes();
            let mut n = 8usize;
            while n > 1
                && ((bytes[n - 1] == 0x00 && (bytes[n - 2] & 0x80) == 0)
                    || (bytes[n - 1] == 0xFF && (bytes[n - 2] & 0x80) != 0))
            {
                n -= 1;
            }
            out.push(0x8a); // LONG1
            out.push(n as u8);
            out.extend_from_slice(&bytes[..n]);
        }
    }

    fn p_bool(out: &mut Vec<u8>, b: bool) {
        out.push(if b { 0x88 } else { 0x89 });
    }

    fn p_newobj(out: &mut Vec<u8>, module: &str, class: &str) {
        p_str(out, module);
        p_str(out, class);
        out.push(0x93); // STACK_GLOBAL
        out.push(0x29); // EMPTY_TUPLE
        out.push(0x81); // NEWOBJ
    }

    fn encode_article(
        out: &mut Vec<u8>,
        mid: &str,
        on_disk: bool,
        decoded: bool,
        data_begin: Option<u64>,
        data_size: Option<u64>,
        crc32: Option<u32>,
    ) {
        p_newobj(out, "legacy.article", "Article");
        out.push(0x7d); // EMPTY_DICT
        out.push(0x28); // MARK
        p_str(out, "article");
        p_str(out, mid);
        p_str(out, "on_disk");
        p_bool(out, on_disk);
        p_str(out, "decoded");
        p_bool(out, decoded);
        p_str(out, "failed");
        p_bool(out, false);
        p_str(out, "data_begin");
        if let Some(v) = data_begin {
            p_int(out, v as i64);
        } else {
            out.push(0x4e); // NONE
        }
        p_str(out, "data_size");
        if let Some(v) = data_size {
            p_int(out, v as i64);
        } else {
            out.push(0x4e);
        }
        p_str(out, "crc32");
        if let Some(c) = crc32 {
            p_int(out, c as i64);
        } else {
            out.push(0x4e);
        }
        out.push(0x75); // SETITEMS
        out.push(0x62); // BUILD
    }

    #[test]
    fn test_pickle_decoder_opcodes_and_cyclic_memo() {
        // Construct a protocol-5 pickle with FRAME, MEMOIZE, BINGET cycle, LONG1 (> i32::MAX),
        // BINFLOAT, EMPTY_SET + ADDITEMS, TUPLE2, NEWOBJ + BUILD.
        let mut body = Vec::new();
        p_newobj(&mut body, "demo.mod", "RootObj");
        body.push(0x94); // MEMOIZE slot 0 -> RootObj
        body.push(0x7d); // EMPTY_DICT
        body.push(0x28); // MARK
        p_str(&mut body, "big_crc");
        p_int(&mut body, 3_410_149_945i64); // > i32::MAX -> LONG1
        p_str(&mut body, "ratio");
        body.push(0x47); // BINFLOAT
        body.extend_from_slice(&0.5f64.to_be_bytes());
        p_str(&mut body, "tags");
        body.push(0x8f); // EMPTY_SET
        body.push(0x28); // MARK
        p_str(&mut body, "alpha");
        p_str(&mut body, "beta");
        body.push(0x90); // ADDITEMS
        p_str(&mut body, "self_ref");
        body.push(0x68); // BINGET 0 (cycle back to RootObj!)
        body.push(0);
        body.push(0x75); // SETITEMS
        body.push(0x62); // BUILD
        body.push(0x2e); // STOP

        let mut full = vec![0x80, 5, 0x95];
        full.extend_from_slice(&(body.len() as u64).to_le_bytes());
        full.extend_from_slice(&body);

        let (arena, root) = decode_pickle(&full).expect("pickle must decode");
        assert_eq!(
            arena.field(root, "big_crc").and_then(|v| arena.as_u32(v)),
            Some(3_410_149_945)
        );
        assert_eq!(arena.field(root, "self_ref"), Some(root));
        let tags = arena.collection_items(arena.field(root, "tags").unwrap());
        assert_eq!(tags.len(), 2);
    }

    #[test]
    fn test_queue_migration_inherits_partial_and_finished_progress_and_reconciles() {
        let dir = tempdir().unwrap();
        let legacy_root = dir.path().join("legacy_incomplete");
        let job_dir = legacy_root.join("job_partial");
        let admin_dir = job_dir.join("__ADMIN__");
        std::fs::create_dir_all(&admin_dir).unwrap();

        // Build two files:
        // 1. done.bin (2 segments, 2000 B total): already completely finished on disk (not in `files`)
        // 2. partial.bin (4 segments, 4000 B total): first 2 segments (0..2000) written on disk
        // 3. unstarted.bin (2 segments, 2000 B total): in `first_articles`, not on disk
        let done_data: Vec<u8> = (0..2000u32).map(|i| (i % 251) as u8).collect();
        let mut partial_data = vec![0u8; 4000];
        for (i, b) in partial_data[..2000].iter_mut().enumerate() {
            *b = ((i * 7 + 13) & 0xFF) as u8;
        }
        let crc_p1 = crc32fast::hash(&partial_data[0..1000]);
        let crc_p2 = crc32fast::hash(&partial_data[1000..2000]);

        std::fs::write(job_dir.join("done.bin"), &done_data).unwrap();
        std::fs::write(job_dir.join("partial.bin"), &partial_data).unwrap();

        let nzb_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="p" date="1700000000" subject='"done.bin" yEnc (1/2)'>
    <groups><group>alt.test</group></groups>
    <segments>
      <segment bytes="1050" number="1">done.1@test</segment>
      <segment bytes="1050" number="2">done.2@test</segment>
    </segments>
  </file>
  <file poster="p" date="1700000000" subject='"partial.bin" yEnc (1/4)'>
    <groups><group>alt.test</group></groups>
    <segments>
      <segment bytes="1050" number="1">part.1@test</segment>
      <segment bytes="1050" number="2">part.2@test</segment>
      <segment bytes="1050" number="3">part.3@test</segment>
      <segment bytes="1050" number="4">part.4@test</segment>
    </segments>
  </file>
  <file poster="p" date="1700000000" subject='"unstarted.bin" yEnc (1/2)'>
    <groups><group>alt.test</group></groups>
    <segments>
      <segment bytes="1050" number="1">unst.1@test</segment>
      <segment bytes="1050" number="2">unst.2@test</segment>
    </segments>
  </file>
</nzb>"#;
        std::fs::write(admin_dir.join("job_partial.nzb"), nzb_xml).unwrap();

        // Build synthetic `*_nzo_data` pickle (using a generic vendor-neutral prefix)
        let mut pkl = vec![0x80, 4];
        p_newobj(&mut pkl, "legacy.queue", "JobObj");
        pkl.push(0x7d); // EMPTY_DICT
        pkl.push(0x28); // MARK
        p_str(&mut pkl, "bytes_downloaded");
        p_int(&mut pkl, 4200);
        p_str(&mut pkl, "status");
        p_str(&mut pkl, "Paused");

        // first_articles: [Article("unst.1@test")]
        p_str(&mut pkl, "first_articles");
        pkl.push(0x5d); // EMPTY_LIST
        pkl.push(0x28); // MARK
        encode_article(&mut pkl, "unst.1@test", false, false, None, None, None);
        pkl.push(0x65); // APPENDS

        // files: [partial.bin, unstarted.bin] (done.bin already removed from `files`)
        p_str(&mut pkl, "files");
        pkl.push(0x5d); // EMPTY_LIST
        pkl.push(0x28); // MARK

        // File 1: partial.bin
        p_newobj(&mut pkl, "legacy.queue", "FileObj");
        pkl.push(0x7d); // EMPTY_DICT
        pkl.push(0x28); // MARK
        p_str(&mut pkl, "filename");
        p_str(&mut pkl, "partial.bin");
        p_str(&mut pkl, "file_size");
        p_int(&mut pkl, 4000);
        p_str(&mut pkl, "decodetable");
        pkl.push(0x5d); // EMPTY_LIST
        pkl.push(0x28); // MARK
        encode_article(&mut pkl, "part.1@test", true, true, Some(0), Some(1000), Some(crc_p1));
        encode_article(&mut pkl, "part.2@test", true, false, Some(1000), Some(1000), Some(crc_p2));
        encode_article(&mut pkl, "part.3@test", false, false, None, None, None);
        encode_article(&mut pkl, "part.4@test", false, false, None, None, None);
        pkl.push(0x65); // APPENDS
        p_str(&mut pkl, "articles");
        pkl.push(0x7d); // EMPTY_DICT (matches real dict layout)
        pkl.push(0x28); // MARK
        p_str(&mut pkl, "k3");
        encode_article(&mut pkl, "part.3@test", false, false, None, None, None);
        p_str(&mut pkl, "k4");
        encode_article(&mut pkl, "part.4@test", false, false, None, None, None);
        pkl.push(0x75); // SETITEMS
        pkl.push(0x75); // SETITEMS
        pkl.push(0x62); // BUILD

        // File 2: unstarted.bin
        p_newobj(&mut pkl, "legacy.queue", "FileObj");
        pkl.push(0x7d);
        pkl.push(0x28);
        p_str(&mut pkl, "filename");
        p_str(&mut pkl, "unstarted.bin");
        p_str(&mut pkl, "articles");
        pkl.push(0x5d);
        pkl.push(0x28);
        encode_article(&mut pkl, "unst.1@test", false, false, None, None, None);
        pkl.push(0x65);
        pkl.push(0x75);
        pkl.push(0x62);

        pkl.push(0x65); // APPENDS (files)
        pkl.push(0x75); // SETITEMS (JobObj dict)
        pkl.push(0x62); // BUILD (JobObj)
        pkl.push(0x2e); // STOP
        std::fs::write(admin_dir.join("legacy_nzo_data"), &pkl).unwrap();

        let queue_json = serde_json::json!({
            "queue": {
                "slots": [
                    {
                        "nzo_id": "nzo_partial_1",
                        "filename": "job_partial",
                        "cat": "*",
                        "status": "Paused",
                        "priority": "Normal",
                        "unpackopts": "3",
                        "script": "None"
                    }
                ]
            }
        })
        .to_string();

        let store = StateStore::open(dir.path().join("state.sqlite")).unwrap();
        let dl_dir = dir.path().join("nzbrush_incomplete");
        let (jobs, files, warns) =
            import_legacy_queue_json_detailed(&store, &dl_dir, &queue_json, Some(&legacy_root))
                .unwrap();
        assert_eq!(jobs, 1);
        assert_eq!(files, 3);
        assert!(warns.is_empty());

        let job = store.get_job("nzo_partial_1").unwrap().unwrap();
        assert_eq!(job.status, JobStatus::Paused);
        assert!(job.paused);
        assert_eq!(job.bytes_total, 8 * 1050);
        // done.bin (2*1050) + partial.bin verified (2*1050) = 4200
        assert_eq!(job.bytes_downloaded, 4200);

        // done.bin: both segments verified with real on-disk CRCs
        let done_segs = store.get_file_segments("nzo_partial_1", 0).unwrap();
        assert!(done_segs.iter().all(|s| s.state == SegmentState::Verified));
        let done_verified = store.get_verified_segments_for_file("nzo_partial_1", 0).unwrap();
        assert_eq!(done_verified.len(), 2);

        // partial.bin: segments 1 & 2 verified, segments 3 & 4 pending
        let part_segs = store.get_file_segments("nzo_partial_1", 1).unwrap();
        assert_eq!(part_segs[0].state, SegmentState::Verified);
        assert_eq!(part_segs[1].state, SegmentState::Verified);
        assert_eq!(part_segs[2].state, SegmentState::Pending);
        assert_eq!(part_segs[3].state, SegmentState::Pending);

        // Verify FileAssembler::reconcile_from_disk accepts all migrated segments and completes cleanly!
        let part_verified = store.get_verified_segments_for_file("nzo_partial_1", 1).unwrap();
        assert_eq!(part_verified.len(), 2);
        let part_meta = &store.get_job_files("nzo_partial_1").unwrap()[1];
        assert_eq!(part_meta.actual_total_size, Some(4000));
        let mut asm = FileAssembler::new(
            job.work_dir.join("partial.bin"),
            true,
            64 * 1024,
            Arc::new(StorageMetrics::default()),
        );
        let rep = asm
            .reconcile_from_disk(part_meta.actual_total_size, None, part_verified)
            .unwrap();
        assert_eq!(rep.kept_segments, vec![1, 2]);
        assert!(rep.invalidated_segments.is_empty());

        // Write only remaining segments 3 & 4 and finalize!
        let s3 = vec![0xAAu8; 1000];
        let s4 = vec![0xBBu8; 1000];
        asm.write_segment(3, 2000, s3.clone(), crc32fast::hash(&s3), 4000, None)
            .unwrap();
        asm.write_segment(4, 3000, s4.clone(), crc32fast::hash(&s4), 4000, None)
            .unwrap();
        let fin = asm.finalize().unwrap();
        assert_eq!(fin.total_size, 4000);

        // unstarted.bin: all segments remain Pending
        let unst_segs = store.get_file_segments("nzo_partial_1", 2).unwrap();
        assert!(unst_segs.iter().all(|s| s.state == SegmentState::Pending));
    }

    #[test]
    fn test_optional_external_snapshot_migration_if_env_set() {
        let Ok(queue_json_path) = std::env::var("NZBRUSH_TEST_LEGACY_QUEUE_JSON") else {
            return;
        };
        let Ok(legacy_inc_dir) = std::env::var("NZBRUSH_TEST_LEGACY_INCOMPLETE_DIR") else {
            return;
        };
        let dir = tempdir().unwrap();
        let store = StateStore::open(dir.path().join("state.sqlite")).unwrap();
        let dl_dir = dir.path().join("incomplete");
        let json_text = std::fs::read_to_string(&queue_json_path).unwrap();
        let (jobs, files, warns) = import_legacy_queue_json_detailed(
            &store,
            &dl_dir,
            &json_text,
            Some(Path::new(&legacy_inc_dir)),
        )
        .unwrap();
        assert!(jobs >= 1);
        assert!(files >= 1);
        assert!(warns.is_empty(), "Unexpected warnings: {warns:?}");

        for job in store.list_active_jobs().unwrap() {
            let left = job.bytes_total.saturating_sub(job.bytes_downloaded);
            let mbleft = left as f64 / 1_048_576.0;
            let job_files = store.get_job_files(&job.nzo_id).unwrap();
            let mut verified_total = 0usize;
            let mut pending_total = 0usize;
            for jf in &job_files {
                let segs = store.get_file_segments(&job.nzo_id, jf.file_index).unwrap();
                let v = segs
                    .iter()
                    .filter(|s| s.state == SegmentState::Verified)
                    .count();
                verified_total += v;
                pending_total += segs.len() - v;
                if v > 0 {
                    let recs = store
                        .get_verified_segments_for_file(&job.nzo_id, jf.file_index)
                        .unwrap();
                    assert_eq!(recs.len(), v, "All verified segments must have full offset/crc32");
                    let mut asm = FileAssembler::new(
                        job.work_dir.join(&jf.filename),
                        true,
                        64 * 1024 * 1024,
                        Arc::new(StorageMetrics::default()),
                    );
                    let rep = asm
                        .reconcile_from_disk(jf.actual_total_size, jf.declared_crc32, recs)
                        .unwrap();
                    assert_eq!(rep.kept_segments.len(), v);
                    assert!(rep.invalidated_segments.is_empty());
                }
            }
            eprintln!(
                "SNAPSHOT JOB name={} status={:?} mb={:.2} mbleft={:.2} verified={} pending={}",
                job.name,
                job.status,
                job.bytes_total as f64 / 1_048_576.0,
                mbleft,
                verified_total,
                pending_total
            );
        }
    }
}

