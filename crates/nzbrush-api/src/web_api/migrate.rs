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

/// Dry-run preview of a legacy `sabnzbd.ini` migration.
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
    let base_dir = preview_base_dir(&live_cfg);
    let (parsed, report) = match import_legacy_ini_with_context(&ini_text, base_dir, None, None) {
        Ok(res) => res,
        Err(e) => {
            let err_msg = redact_urls_in_text(&e.to_string());
            return (
                StatusCode::BAD_REQUEST,
                json!({
                    "status": false,
                    "error": format!("Failed to parse INI: {err_msg}"),
                }),
            );
        }
    };

    let secrets = collect_ini_secrets(&parsed, &ini_text);
    let warnings = scrub_warnings(&report.warnings, &secrets);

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

    let switches = json!({
        "direct_unpack": parsed.direct_unpack,
        "flat_unpack": parsed.flat_unpack,
        "recursive_unpack": parsed.recursive_unpack,
        "pre_check": parsed.pre_check,
        "top_only": parsed.top_only,
        "max_art_tries": parsed.max_art_tries,
        "history_retention": parsed.history_retention,
        "quota_period": parsed.quota_period,
        "quota_size": parsed.quota_size_bytes,
    });

    (
        StatusCode::OK,
        json!({
            "status": true,
            "servers": servers,
            "categories": categories,
            "sorting": sorting,
            "switches": switches,
            "warnings": warnings,
        }),
    )
}

struct MigrateApplyOutcome {
    imported_servers: usize,
    imported_categories: usize,
    imported_sorting: usize,
    imported_switches: usize,
    skipped_servers: usize,
    skipped_categories: usize,
    skipped_sorting: usize,
    synced_servers: Vec<ServerConfig>,
}

/// Selectively apply a legacy `sabnzbd.ini` migration onto live configuration atomically,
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
    let base_dir = preview_base_dir(&live_cfg);
    let (parsed, report) = match import_legacy_ini_with_context(&ini_text, base_dir, None, None) {
        Ok(res) => res,
        Err(e) => {
            let err_msg = redact_urls_in_text(&e.to_string());
            return (
                StatusCode::BAD_REQUEST,
                json!({
                    "status": false,
                    "error": format!("Failed to parse INI: {err_msg}"),
                }),
            );
        }
    };

    let secrets = collect_ini_secrets(&parsed, &ini_text);
    let warnings = scrub_warnings(&report.warnings, &secrets);
    let parsed_cats = imported_categories(&parsed, &report);
    let imported_key_set: HashSet<&str> = report.imported_keys.iter().map(String::as_str).collect();

    let outcome = engine.try_update_config_with::<_, NzbError, _>(|candidate| {
        let mut out = MigrateApplyOutcome {
            imported_servers: 0,
            imported_categories: 0,
            imported_sorting: 0,
            imported_switches: 0,
            skipped_servers: 0,
            skipped_categories: 0,
            skipped_sorting: 0,
            synced_servers: Vec::new(),
        };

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
                        candidate.categories[pos] = cat.clone();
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
            if imported_key_set.contains("direct_unpack") {
                candidate.direct_unpack = parsed.direct_unpack;
                out.imported_switches += 1;
            }
            if imported_key_set.contains("flat_unpack") {
                candidate.flat_unpack = parsed.flat_unpack;
                out.imported_switches += 1;
            }
            if imported_key_set.contains("recursive_unpack") {
                candidate.recursive_unpack = parsed.recursive_unpack;
                out.imported_switches += 1;
            }
            if imported_key_set.contains("pre_check") {
                candidate.pre_check = parsed.pre_check;
                out.imported_switches += 1;
            }
            if imported_key_set.contains("top_only") {
                candidate.top_only = parsed.top_only;
                out.imported_switches += 1;
            }
            if imported_key_set.contains("max_art_tries") {
                candidate.max_art_tries = parsed.max_art_tries;
                out.imported_switches += 1;
            }
            if imported_key_set.contains("history_retention") {
                candidate.history_retention = parsed.history_retention.clone();
                out.imported_switches += 1;
            }
            if imported_key_set.contains("quota_period") {
                candidate.quota_period = parsed.quota_period;
                out.imported_switches += 1;
            }
            if imported_key_set.contains("quota_size") {
                candidate.quota_size_bytes = parsed.quota_size_bytes;
                out.imported_switches += 1;
            }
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

    for srv in outcome.synced_servers {
        engine.upsert_server_live(srv);
    }

    (
        StatusCode::OK,
        json!({
            "status": true,
            "imported": {
                "servers": outcome.imported_servers,
                "categories": outcome.imported_categories,
                "sorting": outcome.imported_sorting,
                "switches": outcome.imported_switches,
            },
            "skipped": {
                "servers": outcome.skipped_servers,
                "categories": outcome.skipped_categories,
                "sorting": outcome.skipped_sorting,
            },
            "warnings": warnings,
        }),
    )
}
