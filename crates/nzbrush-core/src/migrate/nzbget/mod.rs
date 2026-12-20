//! Import flat NZBGet configuration files. No global environment substitution,
//! no file reads, and no imported programs or access-control credentials.
mod automation;
pub use automation::parse_nzbget_rule;
mod settings;
#[cfg(test)]
mod tests;

use super::*;
use crate::config::{DupAction, IpVersion, RssCategorySource};
use std::collections::BTreeMap;

type Fields = HashMap<String, String>;
fn entries(input: &str) -> impl Iterator<Item = (String, &str)> {
    input
        .trim_start_matches('\u{feff}')
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.starts_with(['#', ';']) {
                return None;
            }
            let (key, value) = line.split_once('=')?;
            Some((key.trim().to_ascii_lowercase(), value.trim()))
        })
}

fn indexed(key: &str) -> Option<(&str, u32, &str)> {
    let (head, field) = key.split_once('.')?;
    let pos = head.find(|c: char| c.is_ascii_digit())?;
    let id = head[pos..].parse().ok()?;
    if id == 0 {
        return None;
    }
    let kind = &head[..pos];
    matches!(kind, "server" | "category" | "feed" | "task").then_some((kind, id, field))
}

pub fn is_nzbget_conf(input: &str) -> bool {
    let input = input.trim_start_matches('\u{feff}');
    !input.lines().any(|s| s.trim_start().starts_with('['))
        && entries(input).any(|(key, _)| {
            indexed(&key).is_some()
                || matches!(
                    key.as_str(),
                    "maindir"
                        | "destdir"
                        | "interdir"
                        | "nzbdir"
                        | "directwrite"
                        | "directunpack"
                        | "controlport"
                        | "controlip"
                        | "articlecache"
                        | "downloadrate"
                        | "parthreads"
                        | "monthlyquota"
                        | "dailyquota"
                        | "appendcategorydir"
                        | "diskspace"
                )
        })
}

pub(super) fn apply(input: &str, cfg: &mut Config, report: &mut MigrationReport) -> Result<()> {
    let mut settings = Fields::new();
    let mut parts = BTreeMap::<(String, u32), Fields>::new();
    for (key, value) in entries(input) {
        if let Some((kind, id, field)) = indexed(&key) {
            parts
                .entry((kind.into(), id))
                .or_default()
                .insert(field.into(), value.into());
        } else {
            settings.insert(key, value.into());
        }
    }
    settings::apply(&settings, cfg, report);
    if settings.keys().any(|k| {
        k.contains(':')
            || matches!(
                k.as_str(),
                "extensions"
                    | "scriptdir"
                    | "controlpassword"
                    | "addpassword"
                    | "restrictedpassword"
                    | "controlip"
                    | "securecontrol"
            )
    }) {
        report.warnings.push(
            "NZBGet scripts, extension settings and control credentials were not imported".into(),
        );
    }
    let mut servers = HashMap::new();
    for ((kind, id), f) in &parts {
        if kind == "server" {
            if let Some(s) = server(*id, f, &settings, report) {
                servers.insert(id.to_string(), s.name.clone());
                servers.insert(s.display_name.to_ascii_lowercase(), s.name.clone());
                report.imported_servers.push(s.name.clone());
                cfg.servers.push(s);
            } else {
                report.warnings.push(format!("Skipped invalid Server{id}"))
            }
        }
    }
    for ((kind, id), f) in parts {
        if !get(&f, "extensions").is_empty() {
            report
                .warnings
                .push(format!("Skipped extensions for {kind}{id}"))
        }
        match kind.as_str() {
            "category" => category(id, &f, &settings, cfg, report),
            "feed" => automation::feed(id, &f, cfg, report),
            "task" => automation::task(id, &f, &servers, cfg, report),
            _ => {}
        }
    }
    crate::policy::extensions::ExtensionPolicy::new(cfg)?;
    Ok(())
}
fn get<'a>(f: &'a Fields, k: &str) -> &'a str {
    f.get(k).map_or("", String::as_str)
}
fn list(s: &str) -> Vec<String> {
    s.split([',', ';'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}
fn server(
    id: u32,
    f: &Fields,
    global: &Fields,
    report: &mut MigrationReport,
) -> Option<ServerConfig> {
    let host = get(f, "host");
    if host.is_empty()
        || host.contains(['@', '/', '?', '#'])
        || host.chars().any(char::is_whitespace)
    {
        return None;
    }
    let ssl = match f.get("encryption") {
        Some(v) => parse_ini_bool_checked(v)?,
        None => true,
    };
    let port = match f.get("port") {
        Some(v) => v.parse::<u16>().ok()?,
        None => {
            if ssl {
                563
            } else {
                119
            }
        }
    };
    if port == 0 {
        return None;
    }
    let connections = match f.get("connections") {
        Some(v) => v.parse::<usize>().ok()?,
        None => 8,
    };
    if !(1..=1000).contains(&connections) {
        return None;
    }
    let verify = get(f, "certverification").to_ascii_lowercase();
    let ssl_verify = match verify.as_str() {
        "none" => TlsVerifyLevel::Disabled,
        "minimal" => TlsVerifyLevel::Minimal,
        "" if !ini_bool(global, "certcheck", true) => TlsVerifyLevel::Disabled,
        _ => TlsVerifyLevel::Strict,
    };
    if ssl && ssl_verify != TlsVerifyLevel::Strict {
        report
            .warnings
            .push(format!("Server{id} uses reduced TLS verification"))
    }
    let name = format!("nzbget-server-{id}");
    let display_name = if get(f, "name").is_empty() {
        host
    } else {
        get(f, "name")
    };
    let password = get(f, "password");
    if password.starts_with("sec:") || password.contains("${") {
        return None;
    }
    report.redacted_secrets_count += usize::from(!password.is_empty());
    Some(ServerConfig {
        name,
        display_name: display_name.into(),
        host: host.into(),
        port,
        enabled: ini_bool(f, "active", true),
        optional: ini_bool(f, "optional", false),
        username: get(f, "username").into(),
        password: password.into(),
        ssl,
        ssl_verify,
        ssl_ciphers: get(f, "cipher").into(),
        send_group: ini_bool(f, "joingroup", false),
        priority: ini_parsed(f, "level", 0u32).min(99) as u8,
        retention_days: ini_parsed(f, "retention", 0),
        server_group: ini_parsed(f, "group", 0),
        timeout_secs: ini_parsed(global, "articletimeout", 60u64).max(1),
        ip_version: match get(f, "ipversion").to_ascii_lowercase().as_str() {
            "ipv4" | "4" => IpVersion::V4Only,
            "ipv6" | "6" => IpVersion::V6Only,
            _ => IpVersion::Auto,
        },
        notes: get(f, "notes").into(),
        connections,
        ..Default::default()
    })
}

fn category(id: u32, f: &Fields, global: &Fields, cfg: &mut Config, r: &mut MigrationReport) {
    let name = get(f, "name");
    if name.is_empty()
        || name.contains(['/', '\\'])
        || matches!(name, "." | ".." | "*")
        || cfg
            .categories
            .iter()
            .any(|c| c.name.eq_ignore_ascii_case(name))
    {
        r.warnings.push(format!("Skipped invalid Category{id}"));
        return;
    }
    let dir = if get(f, "destdir").is_empty() {
        if ini_bool(global, "appendcategorydir", true) {
            name.into()
        } else {
            String::new()
        }
    } else if let Some(path) = settings::expand(global, get(f, "destdir")) {
        std::path::Path::new(&path)
            .strip_prefix(&cfg.complete_dir)
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or(path)
    } else {
        r.warnings
            .push(format!("Skipped unresolved Category{id} directory"));
        return;
    };
    cfg.categories.push(CategoryConfig {
        name: name.into(),
        dir,
        order: cfg.categories.len() as i32,
        aliases: list(get(f, "aliases")),
        pp: f
            .get("unpack")
            .and_then(|x| parse_ini_bool_checked(x))
            .map(|yes| settings::post_level(yes, global)),
        ..Default::default()
    });
    r.imported_categories.push(name.into());
}
