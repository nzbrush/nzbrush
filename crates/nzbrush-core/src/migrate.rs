use crate::config::{
    CategoryConfig, Config, PostProcessLevel, Priority, ServerConfig, TlsVerifyLevel,
};
use crate::error::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;

/// Redacted validation & migration report for legacy INI import.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationReport {
    pub imported_servers: Vec<String>,
    pub imported_categories: Vec<String>,
    pub imported_keys: Vec<String>,
    pub redacted_secrets_count: usize,
    pub warnings: Vec<String>,
}

/// Import a legacy nested INI configuration text into a NZBrush `Config`.
/// Covers `[misc]`, `[servers]`, `[categories]`, proxy, paths, and API keys.
/// Secrets are never emitted in the returned `MigrationReport`.
pub fn import_legacy_ini(ini_text: &str, base_dir: PathBuf) -> Result<(Config, MigrationReport)> {
    let mut cfg = Config::with_base_dir(&base_dir);
    let mut report = MigrationReport {
        imported_servers: Vec::new(),
        imported_categories: Vec::new(),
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
                    misc.insert(key, val);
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

    Ok((cfg, report))
}

fn parse_ini_bool(s: &str) -> bool {
    matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on")
}
