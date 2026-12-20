//! Read-only diagnostics. No shell commands, external address probes or script contents.
use super::*;
use nzbrush_core::config::{Config, ScheduleAction, TlsVerifyLevel};

pub(super) fn info() -> Value {
    json!({
        "OS":{"Name":std::env::consts::OS,"Version":""},
        "CPU":{"Arch":std::env::consts::ARCH,"Model":""},
        "Network":{"PublicIP":"","PrivateIP":""},"Tools":[],"Libraries":[]
    })
}

pub(super) fn health(cfg: &Config) -> Value {
    let mut alerts = vec![];
    let mut sections = vec![];
    let mut section = |name: &str, checks: Vec<(String, &str, &str)>| {
        let mut options = vec![];
        for (option, severity, message) in checks {
            let row = json!({"Name":option,"Status":{"Severity":severity,"Message":message}});
            if severity != "Ok" {
                alerts.push(row.clone())
            }
            options.push(row)
        }
        sections.push(json!({"Name":name,"Alerts":[],"Options":options,"Subsections":[]}));
    };
    let mut paths = vec![];
    for (option, path, min) in [
        ("InterDir", &cfg.download_dir, cfg.min_free_space_bytes),
        ("DestDir", &cfg.complete_dir, cfg.complete_free),
    ] {
        let (free, total) = crate::handlers::query_disk_space_bytes(path);
        let (severity, message) = if path.is_file() {
            ("Error", "Expected a directory.")
        } else if total == 0 {
            ("Warning", "Storage capacity unavailable.")
        } else if free == 0 || free < min {
            ("Error", "Insufficient free space.")
        } else {
            ("Ok", "")
        };
        paths.push((option.into(), severity, message));
    }
    section("Paths", paths);
    let mut servers = vec![];
    let mut enabled = false;
    for (i, s) in cfg.servers.iter().enumerate().filter(|(_, s)| s.enabled) {
        enabled = true;
        let (severity, message) = if s.host.trim().is_empty() || s.port == 0 || s.connections == 0 {
            ("Error", "Missing host, port or connections.")
        } else if s.ssl && matches!(s.ssl_verify, TlsVerifyLevel::Disabled) {
            ("Warning", "Certificate verification disabled.")
        } else if !s.ssl && !s.password.is_empty() {
            ("Warning", "Credentials sent without TLS.")
        } else {
            ("Ok", "")
        };
        servers.push((format!("Server{}", i + 1), severity, message));
    }
    if !enabled {
        servers.push((
            "Server1.Active".into(),
            "Warning",
            "No enabled news server.",
        ))
    }
    section("NewsServers", servers);
    let mut feeds = vec![];
    for (i, f) in cfg.rss_feeds.iter().enumerate().filter(|(_, f)| f.enabled) {
        let (severity, message) = if f.effective_uris().is_empty() {
            ("Error", "Missing feed URL.")
        } else if !f.cert_verification {
            ("Warning", "Certificate verification disabled.")
        } else {
            ("Ok", "")
        };
        feeds.push((format!("Feed{}", i + 1), severity, message))
    }
    section("Feeds", feeds);
    let status = if alerts.iter().any(|a| a["Status"]["Severity"] == "Error") {
        "Error"
    } else if alerts.is_empty() {
        "Ok"
    } else {
        "Warning"
    };
    json!({"Status":status,"Sections":sections,"Alerts":alerts})
}

pub(crate) fn extensions(cfg: &Config) -> Value {
    let Some(dir) = cfg.script_dir.as_ref() else {
        return json!([]);
    };
    let Ok(entries) = std::fs::read_dir(dir) else {
        return json!([]);
    };
    let secrets = rpc_secrets(cfg);
    let mut rows = std::collections::BTreeMap::new();
    for entry in entries.flatten().take(4096) {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if name.starts_with('.')
            || name.trim() != name
            || name.chars().any(char::is_control)
            || !entry
                .file_type()
                .is_ok_and(|kind| kind.is_file() || kind.is_dir())
            || scrub_secrets_in_text(&name, &secrets) != name
        {
            continue;
        }
        let Ok(path) = nzbrush_engine::scripts::resolve_script_path(cfg, &name) else {
            continue;
        };
        let Some(main) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if main.chars().any(char::is_control) || scrub_secrets_in_text(main, &secrets) != main {
            continue;
        }
        let kind = nzbrush_engine::scripts::extensions::manifest_kind(cfg, &name)
            .map(|k| k.to_ascii_uppercase());
        if kind.is_none() && entry.file_type().is_ok_and(|ty| ty.is_dir()) {
            continue;
        }
        let declares = |hook: &str| {
            kind.as_ref()
                .is_some_and(|k| k.split([',', ';', ' ', '/', '|']).any(|h| h == hook))
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if !path
                .symlink_metadata()
                .is_ok_and(|m| m.permissions().mode() & 0o111 != 0)
            {
                continue;
            }
        }
        let feed = declares("FEED")
            || cfg
                .rss_feeds
                .iter()
                .any(|f| f.feed_script.as_ref() == Some(&name));
        let scheduled = declares("SCHEDULER")
            || cfg.schedules.iter().any(
                |task| matches!(&task.action,ScheduleAction::Process{program} if program==&name),
            );
        let queue = declares("QUEUE") || cfg.end_queue_script.as_ref() == Some(&name);
        let scan = declares("SCAN") || cfg.pre_script.as_ref() == Some(&name);
        let post = declares("POST-PROCESSING")
            || (kind.is_none() && !feed && !scheduled && !queue && !scan)
            || cfg
                .categories
                .iter()
                .any(|c| c.script.as_ref() == Some(&name))
            || cfg.postproc_success_scripts.contains(&name)
            || cfg.postproc_failure_scripts.contains(&name);
        rows.insert(name.clone(),json!({"Entry":main,"Location":"","RootDir":"","Name":name,"DisplayName":name,
            "About":"","Author":"","Homepage":"","License":"","Version":"","NZBGetMinVersion":"",
            "PostScript":post,"FeedScript":feed,"ScanScript":scan,"QueueScript":queue,"SchedulerScript":scheduled,
            "QueueEvents":"","TaskTime":"","Description":[],"Requirements":[],"Options":[],"Commands":[],"Sections":[]}));
    }
    Value::Array(rows.into_values().collect())
}

#[cfg(all(test, unix))]
#[test]
fn local_inventory_hides_secrets_and_never_executes_files() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path());
    cfg.script_dir = Some(tmp.path().into());
    cfg.api_key = "private-sentinel".into();
    for name in ["visible.sh", "private-sentinel.sh", ".hidden"] {
        let path = tmp.path().join(name);
        std::fs::write(&path, b"#!/bin/sh\nexit 1").unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    symlink("visible.sh", tmp.path().join("linked.sh")).unwrap();
    let result = extensions(&cfg);
    assert_eq!(result.as_array().unwrap().len(), 1);
    assert_eq!(result[0]["Entry"], "visible.sh");
    assert_eq!(result[0]["RootDir"], "");
    let dir = tmp.path().join("example");
    std::fs::create_dir(&dir).unwrap();
    let main = dir.join("main.sh");
    std::fs::write(&main, b"#!/bin/sh\nexit 1").unwrap();
    std::fs::set_permissions(&main, std::fs::Permissions::from_mode(0o700)).unwrap();
    let manifest = dir.join("manifest.json");
    std::fs::write(&manifest,r#"{"main":"main.sh","kind":"FEED","displayName":"/private/path","options":[{"name":"Password","value":"password-secret"}]}"#).unwrap();
    let inventory = extensions(&cfg);
    assert_eq!(inventory[0]["Name"], "example");
    assert_eq!(inventory[0]["Entry"], "main.sh");
    assert_eq!(inventory[0]["FeedScript"], true);
    assert_eq!(inventory[0]["PostScript"], false);
    assert!(!inventory.to_string().contains("/private/path"));
    assert!(!inventory.to_string().contains("password-secret"));
    std::fs::write(&manifest, r#"{"main":"../visible.sh","kind":"SCAN"}"#).unwrap();
    assert_eq!(extensions(&cfg), result);
    std::fs::write(
        tmp.path().join("visible.sh"),
        b"### NZBGET SCAN/QUEUE SCRIPT\n",
    )
    .unwrap();
    std::fs::write(
        &manifest,
        r#"{"main":"main.sh","kind":"POST-PROCESSING/SCHEDULER"}"#,
    )
    .unwrap();
    let hooks = extensions(&cfg);
    assert_eq!(hooks[0]["PostScript"], true);
    assert_eq!(hooks[0]["SchedulerScript"], true);
    assert_eq!(hooks[1]["ScanScript"], true);
    assert_eq!(hooks[1]["QueueScript"], true);
    assert_eq!(hooks[1]["PostScript"], false);
    cfg.servers.clear();
    assert!(health(&cfg)["Alerts"]
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a["Name"] == "Server1.Active"));
}
