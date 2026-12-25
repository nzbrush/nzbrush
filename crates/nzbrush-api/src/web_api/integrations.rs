use super::helpers::{
    parse_bool_opt, rehydrate_masked_url, rehydrate_masked_url_list, rehydrate_rss_urls_strict,
};
use crate::search_cache::{scrub_indexer_caps, CachedIndexerCaps, IndexerCapsCacheKey};
use crate::search_tokens::{
    collect_indexer_secrets, sanitize_upstream_field, scrub_secrets_in_text,
};
use crate::ApiState;
use axum::http::StatusCode;
use nzbrush_core::config::{
    collect_config_secrets, collect_url_secret_values, mask_secret, redact_url_secrets,
    redact_urls_in_text, NotificationChannel, NotificationChannelKind, NotifyEvent,
    PostProcessLevel, Priority, RssFeedConfig, RssFilterAction, RssFilterRule, ScheduleAction,
    ScheduleItem, SmtpTlsMode, SortType, SortingRule, SECRET_MASK,
};
use nzbrush_core::indexer_policy::{
    parse_indexer_key_intent, resolve_indexer_test_draft, IndexerFormInput, IndexerPolicyError,
    DEFAULT_INDEXER_API_LIMIT_WINDOW_HOURS, MAX_INDEXER_API_LIMIT_WINDOW_HOURS,
};
use nzbrush_core::sorting::{parse_media_name, plan_file_sort, ParsedMedia};
use nzbrush_engine::engine::{IndexerMutationError, NzbEngine};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use uuid::Uuid;

pub(super) fn handle_set_sorting(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let Some(name) = params
        .get("name")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    else {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing sorting rule 'name'" }),
        );
    };
    let template = params
        .get("template")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    if template.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Sorting template cannot be empty" }),
        );
    }
    let sort_type = match params
        .get("sort_type")
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("movie") => SortType::Movie,
        Some("tv") => SortType::Tv,
        Some("date") => SortType::Date,
        _ => SortType::Generic,
    };
    let enabled = parse_bool_opt(params.get("enabled")).unwrap_or(true);
    let categories: Vec<String> = params
        .get("categories")
        .map(|c| {
            c.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let min_size_bytes = match parse_optional_size_param(params, "min_size_bytes") {
        Ok(n) => n.unwrap_or(0),
        Err(error) => {
            return (
                StatusCode::BAD_REQUEST,
                json!({"status":false, "error":error}),
            )
        }
    };
    let multipart_label = params
        .get("multipart_label")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();

    let rule = SortingRule {
        name: name.to_string(),
        enabled,
        sort_type,
        template,
        categories,
        min_size_bytes,
        multipart_label,
    };
    engine.upsert_sorting_rule(rule.clone());
    (StatusCode::OK, json!({ "status": true, "rule": rule }))
}

pub(super) fn handle_del_sorting(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let name = params
        .get("name")
        .or_else(|| params.get("value"))
        .map(|s| s.trim())
        .unwrap_or("");
    let ok = engine.remove_sorting_rule(name);
    (StatusCode::OK, json!({ "status": ok }))
}

pub(super) fn handle_reorder_sorting(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let order: Vec<String> = params
        .get("order")
        .or_else(|| params.get("value"))
        .map(|s| {
            s.split(',')
                .map(|p| p.trim().to_string())
                .filter(|p| !p.is_empty())
                .collect()
        })
        .unwrap_or_default();
    if order.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing 'order' CSV of sorter names" }),
        );
    }
    engine.reorder_sorting_rules(&order);
    let cfg = engine.config_snapshot();
    (
        StatusCode::OK,
        json!({ "status": true, "sorting": cfg.sorting }),
    )
}

pub(super) fn handle_preview_sorting(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let sample_name = params
        .get("sample")
        .or_else(|| params.get("name"))
        .map(|s| s.trim())
        .unwrap_or("");
    if sample_name.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing 'sample' filename or release name" }),
        );
    }
    let category = params
        .get("category")
        .or_else(|| params.get("cat"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("*");
    let ext = params
        .get("ext")
        .map(|s| s.trim().trim_start_matches('.'))
        .filter(|s| !s.is_empty())
        .unwrap_or("mkv");
    let size_bytes = match parse_optional_u64_param(params, "size_bytes") {
        Ok(n) => n.unwrap_or(1_500_000_000),
        Err(error) => {
            return (
                StatusCode::BAD_REQUEST,
                json!({"status":false, "error":error}),
            )
        }
    };

    let mut cfg = engine.config_snapshot();
    // Optional draft template preview without mutating config
    if let Some(draft_tpl) = params.get("template").filter(|s| !s.trim().is_empty()) {
        let draft_type = match params
            .get("sort_type")
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
        {
            Some("movie") => SortType::Movie,
            Some("tv") => SortType::Tv,
            Some("date") => SortType::Date,
            _ => SortType::Generic,
        };
        let draft_cats: Vec<String> = params
            .get("categories")
            .map(|c| {
                c.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        cfg.sorting = vec![SortingRule {
            name: params
                .get("rule_name")
                .cloned()
                .unwrap_or_else(|| "Draft Rule".into()),
            enabled: true,
            sort_type: draft_type,
            template: draft_tpl.clone(),
            categories: draft_cats,
            min_size_bytes: match parse_optional_size_param(params, "min_size_bytes") {
                Ok(n) => n.unwrap_or(0),
                Err(error) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        json!({"status":false, "error":error}),
                    )
                }
            },
            multipart_label: String::new(),
        }];
    }

    let parsed = parse_media_name(sample_name);
    let sample_file = PathBuf::from(format!("{sample_name}.{ext}"));
    let plan = plan_file_sort(sample_name, category, &sample_file, size_bytes, &cfg);
    let matched_rule = plan.matched_rule.clone();
    let planned_path = Some(plan.relative_output_path.to_string_lossy().into_owned());
    let reason = if matched_rule.is_some() {
        String::new()
    } else if cfg.sorting.iter().all(|r| !r.enabled) {
        "No enabled sorting rules configured".into()
    } else if parsed.is_none() {
        "Could not extract movie/TV/date metadata from sample name".into()
    } else {
        "No enabled sorting rule matched the category and media type".into()
    };

    let parsed_json = parsed.map(|p| match p {
        ParsedMedia::Tv {
            show,
            season,
            episode,
            ep_title,
        } => json!({
            "type": "tv",
            "show": show,
            "season": season,
            "episode": episode,
            "ep_title": ep_title,
        }),
        ParsedMedia::Episodes {
            show,
            season,
            episodes,
        } => json!({
            "type": "tv", "show":show, "season":season, "episodes":episodes,
            "episode":episodes.first(), "ep_title":"",
        }),
        ParsedMedia::Date {
            show,
            year,
            month,
            day,
        } => json!({
            "type": "date",
            "show": show,
            "year": year,
            "month": month,
            "day": day,
        }),
        ParsedMedia::Movie { title, year } => json!({
            "type": "movie",
            "title": title,
            "year": year,
        }),
    });

    (
        StatusCode::OK,
        json!({
            "status": true,
            "matched": matched_rule.is_some(),
            "matched_rule": matched_rule,
            "preview_path": planned_path,
            "reason": reason,
            "parsed": parsed_json,
        }),
    )
}

pub(super) fn handle_set_notification(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    match handle_set_notification_inner(engine, params) {
        Ok(ch) => {
            engine.upsert_notification(ch.clone());
            (StatusCode::OK, json!({ "status": true, "name": ch.name }))
        }
        Err(msg) => (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": msg }),
        ),
    }
}

pub(super) fn handle_del_notification(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let name = params
        .get("name")
        .or_else(|| params.get("value"))
        .map(|s| s.trim())
        .unwrap_or("");
    let ok = engine.remove_notification(name);
    (StatusCode::OK, json!({ "status": ok }))
}

pub(super) async fn handle_test_notification(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let use_saved = parse_bool_opt(params.get("use_saved")).unwrap_or(false);
    let ch = if use_saved {
        let name = params
            .get("name")
            .or_else(|| params.get("value"))
            .map(|s| s.trim())
            .unwrap_or("");
        let cfg = engine.config_snapshot();
        match cfg
            .notifications
            .into_iter()
            .find(|c| c.name.eq_ignore_ascii_case(name))
        {
            Some(found) => found,
            None => {
                return (
                    StatusCode::BAD_REQUEST,
                    json!({ "status": false, "error": format!("Saved notification channel '{name}' not found") }),
                );
            }
        }
    } else {
        match parse_notification_channel_from_params(engine, params, true) {
            Ok(draft) => draft,
            Err(msg) => {
                return (
                    StatusCode::BAD_REQUEST,
                    json!({ "status": false, "error": msg }),
                );
            }
        }
    };

    let mut rec = engine.test_notification(&ch).await;
    rec.error = rec.error.map(|e| redact_urls_in_text(&e));
    (
        StatusCode::OK,
        json!({
            "status": rec.success,
            "tested_source": if use_saved { "saved" } else { "draft" },
            "record": rec,
        }),
    )
}

fn handle_set_notification_inner(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> std::result::Result<NotificationChannel, String> {
    parse_notification_channel_from_params(engine, params, false)
}

fn parse_notification_channel_from_params(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
    for_test: bool,
) -> std::result::Result<NotificationChannel, String> {
    let name = params
        .get("name")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing notification channel 'name'".to_string())?;
    let cfg_snap = engine.config_snapshot();
    let existing = cfg_snap
        .notifications
        .iter()
        .find(|c| c.name.eq_ignore_ascii_case(name));

    let kind_str = params
        .get("kind")
        .or_else(|| params.get("type"))
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "webhook".into());

    let enabled = parse_bool_opt(params.get("enabled")).unwrap_or(true);
    let mut events: Vec<NotifyEvent> = Vec::new();
    if let Some(ev_str) = params.get("events") {
        for raw_tok in ev_str.split(',') {
            let tok = raw_tok.trim();
            if tok.is_empty() {
                continue;
            }
            match parse_notify_event(tok) {
                Some(ev) => events.push(ev),
                None => {
                    return Err(format!("Unknown notification event '{tok}'"));
                }
            }
        }
    }
    let categories: Vec<String> = params
        .get("categories")
        .map(|s| {
            s.split(',')
                .map(|c| c.trim().to_string())
                .filter(|c| !c.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let kind = match kind_str.as_str() {
        "smtp" | "email" => {
            let prev = existing.and_then(|c| match &c.kind {
                NotificationChannelKind::Smtp {
                    host,
                    port,
                    password,
                    tls_mode,
                    custom_ca_pem,
                    ..
                } => Some((
                    host.clone(),
                    *port,
                    password.clone(),
                    *tls_mode,
                    custom_ca_pem.clone(),
                )),
                _ => None,
            });
            let host = params
                .get("host")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "SMTP host is required".to_string())?;
            let port = params
                .get("port")
                .and_then(|s| s.trim().parse::<u16>().ok())
                .unwrap_or(25);
            let tls_mode = match params
                .get("tls_mode")
                .map(|s| s.trim().to_ascii_lowercase())
                .as_deref()
            {
                Some("starttls") => SmtpTlsMode::StartTls,
                Some("implicit_tls") => SmtpTlsMode::ImplicitTls,
                _ => SmtpTlsMode::Plain,
            };
            let target_changed = for_test
                && prev.as_ref().is_some_and(|(ph, pp, _, pt, _)| {
                    !ph.trim().eq_ignore_ascii_case(host.trim()) || *pp != port || *pt != tls_mode
                });
            let username = params.get("username").cloned().unwrap_or_default();
            let password = if parse_bool_opt(params.get("clear_password")).unwrap_or(false) {
                String::new()
            } else if target_changed {
                match params.get("password") {
                    Some(pw) if pw == SECRET_MASK => {
                        return Err("Cannot reuse stored SMTP password when testing a different host, port, or TLS mode".into());
                    }
                    Some(pw) => pw.clone(),
                    None => String::new(),
                }
            } else {
                match params.get("password") {
                    Some(pw) if pw == SECRET_MASK || (pw.is_empty() && prev.is_some()) => prev
                        .as_ref()
                        .map(|(_, _, p, _, _)| p.clone())
                        .unwrap_or_default(),
                    Some(pw) => pw.clone(),
                    None => prev
                        .as_ref()
                        .map(|(_, _, p, _, _)| p.clone())
                        .unwrap_or_default(),
                }
            };
            let from = params
                .get("from")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "nzbrush@localhost".into());
            let to: Vec<String> = params
                .get("to")
                .map(|s| {
                    s.split(',')
                        .map(|t| t.trim().to_string())
                        .filter(|t| !t.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            if to.is_empty() {
                return Err("SMTP recipient ('to') is required".into());
            }
            NotificationChannelKind::Smtp {
                host,
                port,
                username,
                password,
                from,
                to,
                template: params.get("template").cloned().filter(|s| !s.is_empty()),
                tls_mode,
                custom_ca_pem: prev.and_then(|(_, _, _, _, ca)| ca),
            }
        }
        "apprise" => {
            let prev_urls = existing
                .and_then(|c| match &c.kind {
                    NotificationChannelKind::Apprise { urls } => Some(urls.clone()),
                    _ => None,
                })
                .unwrap_or_default();
            let raw = params.get("urls").map(|s| s.trim()).unwrap_or("");
            let urls: Vec<String> = if raw.is_empty() {
                prev_urls
            } else {
                let submitted: Vec<String> = raw
                    .split(['\n', ','])
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                rehydrate_masked_url_list(&submitted, &prev_urls, for_test)?
            };
            if urls.is_empty() {
                return Err("At least one Apprise URL is required".into());
            }
            NotificationChannelKind::Apprise { urls }
        }
        "script" => {
            let script_name = params
                .get("script_name")
                .or_else(|| params.get("script"))
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "Notification script name is required".to_string())?;
            NotificationChannelKind::Script { script_name }
        }
        "desktop" => NotificationChannelKind::Desktop,
        _ => {
            let prev_url = existing.and_then(|c| match &c.kind {
                NotificationChannelKind::Webhook { url, .. } => Some(url.clone()),
                _ => None,
            });
            let raw_url = params.get("url").map(|s| s.trim()).unwrap_or("");
            let url = if raw_url.is_empty() {
                prev_url.unwrap_or_default()
            } else if raw_url.contains(SECRET_MASK) {
                rehydrate_masked_url(raw_url, prev_url.as_deref(), for_test)?
            } else {
                raw_url.to_string()
            };
            if url.is_empty() {
                return Err("Webhook URL is required".into());
            }
            NotificationChannelKind::Webhook {
                url,
                headers: HashMap::new(),
            }
        }
    };

    Ok(NotificationChannel {
        name: name.to_string(),
        enabled,
        kind,
        events,
        categories,
    })
}

fn parse_notify_event(tok: &str) -> Option<NotifyEvent> {
    match tok.to_ascii_lowercase().as_str() {
        "startup" => Some(NotifyEvent::Startup),
        "shutdown" => Some(NotifyEvent::Shutdown),
        "pause_resume" => Some(NotifyEvent::PauseResume),
        "download" | "nzb_added" => Some(NotifyEvent::NzbAdded),
        "pp" | "post_process_start" => Some(NotifyEvent::PostProcessStart),
        "complete" => Some(NotifyEvent::Complete),
        "failed" => Some(NotifyEvent::Failed),
        "queue_done" => Some(NotifyEvent::QueueDone),
        "new_login" | "login_failed" => Some(NotifyEvent::LoginFailed),
        "warning" => Some(NotifyEvent::Warning),
        "error" => Some(NotifyEvent::Error),
        "disk_full" => Some(NotifyEvent::DiskFull),
        "quota" | "quota_reached" => Some(NotifyEvent::QuotaReached),
        "other" => Some(NotifyEvent::Other),
        _ => None,
    }
}

pub(super) fn handle_set_schedule(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let id = params
        .get("id")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("sched_{}", &Uuid::new_v4().simple().to_string()[..8]));
    let enabled = parse_bool_opt(params.get("enabled")).unwrap_or(true);
    let hour = params
        .get("hour")
        .and_then(|s| s.trim().parse::<u8>().ok())
        .filter(|&h| h <= 23)
        .unwrap_or(0);
    let minute = params
        .get("minute")
        .and_then(|s| s.trim().parse::<u8>().ok())
        .filter(|&m| m <= 59)
        .unwrap_or(0);
    let days: Vec<u8> = params
        .get("days")
        .map(|s| {
            s.split(',')
                .filter_map(|d| d.trim().parse::<u8>().ok())
                .filter(|&d| (1..=7).contains(&d))
                .collect()
        })
        .unwrap_or_default();
    let action_name = params
        .get("action")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let arg = params
        .get("arg")
        .or_else(|| params.get("value"))
        .map(|s| s.trim())
        .unwrap_or("");
    let arg2 = params
        .get("arg2")
        .or_else(|| params.get("value2"))
        .map(|s| s.trim())
        .unwrap_or("");

    let action = match action_name.as_str() {
        "pause_download" | "pause" => ScheduleAction::PauseDownload,
        "resume_download" | "resume" => ScheduleAction::ResumeDownload,
        "pause_post_proc" | "pause_pp" => ScheduleAction::PausePostProc,
        "resume_post_proc" | "resume_pp" => ScheduleAction::ResumePostProc,
        "speed_limit" | "speedlimit" => {
            let Some(bps) = super::parse_byte_size_with_units(arg, true) else {
                return (
                    StatusCode::BAD_REQUEST,
                    json!({"status": false, "error": "Invalid speed limit: use bytes per second or a size such as 5M"}),
                );
            };
            ScheduleAction::SpeedLimit { bps }
        }
        "enable_server" => ScheduleAction::EnableServer {
            server: arg.to_string(),
        },
        "disable_server" => ScheduleAction::DisableServer {
            server: arg.to_string(),
        },
        "pause_category" => ScheduleAction::PauseCategory {
            category: arg.to_string(),
        },
        "resume_category" => ScheduleAction::ResumeCategory {
            category: arg.to_string(),
        },
        "set_priority" => {
            let prio = arg2
                .parse::<i32>()
                .ok()
                .and_then(Priority::from_i32)
                .unwrap_or(Priority::Normal);
            ScheduleAction::SetPriority {
                category: arg.to_string(),
                priority: prio,
            }
        }
        "scan_watch_dir" => ScheduleAction::ScanWatchDir,
        "read_rss" => ScheduleAction::ReadRss,
        "backup" => ScheduleAction::Backup,
        "purge_history" => ScheduleAction::PurgeHistory,
        "process" => {
            if nzbrush_engine::scripts::scheduled_program(&engine.config_snapshot(), arg).is_err() {
                return (
                    StatusCode::BAD_REQUEST,
                    json!({"status":false,"error":"Choose an executable file in the scripts directory"}),
                );
            }
            ScheduleAction::Process {
                program: arg.into(),
            }
        }
        "reset_quota" => ScheduleAction::ResetQuota,
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                json!({ "status": false, "error": format!("Unknown schedule action '{action_name}'") }),
            );
        }
    };

    let item = ScheduleItem {
        id,
        enabled,
        days,
        hour,
        minute,
        priority: params
            .get("priority")
            .and_then(|s| s.trim().parse::<i32>().ok())
            .unwrap_or(0),
        action,
    };
    engine.upsert_schedule(item.clone());
    (StatusCode::OK, json!({ "status": true, "schedule": item }))
}

pub(super) fn handle_del_schedule(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let id = params
        .get("id")
        .or_else(|| params.get("value"))
        .map(|s| s.trim())
        .unwrap_or("");
    let ok = engine.remove_schedule(id);
    (StatusCode::OK, json!({ "status": ok }))
}

pub(super) fn handle_set_rss(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    match parse_rss_feed_from_params(engine, params) {
        Ok(feed) => match engine.save_rss_feed_atomic(feed.clone()) {
            Ok(()) => (
                StatusCode::OK,
                json!({
                    "status": true,
                    "feed": {
                        "name": feed.name,
                        "uri": redact_url_secrets(&feed.uri),
                        "uris": feed.uris.iter().map(|u| redact_url_secrets(u)).collect::<Vec<_>>(),
                        "enabled": feed.enabled,
                        "dupe_by_media": feed.dupe_by_media, "dupe_score": feed.dupe_score,
                "poll_minutes": feed.poll_minutes, "category_source": feed.category_source, "download_initial": feed.download_initial, "is_cart": feed.is_cart,
                        "cert_verification":feed.cert_verification,"feed_script":feed.feed_script,"allow_duplicates": feed.allow_duplicates,
                        "filters": feed.filters,
                    }
                }),
            ),
            Err(e) => {
                let secrets = collect_config_secrets(&engine.config_snapshot());
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({
                        "status": false,
                        "error": scrub_secrets_in_text(&e.to_string(), &secrets),
                    }),
                )
            }
        },
        Err(msg) => (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": msg }),
        ),
    }
}

pub(super) fn handle_del_rss(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let name = params
        .get("name")
        .or_else(|| params.get("value"))
        .map(|s| s.trim())
        .unwrap_or("");
    match engine.remove_rss_feed_atomic(name) {
        Ok(ok) => (StatusCode::OK, json!({ "status": ok })),
        Err(e) => {
            let secrets = collect_config_secrets(&engine.config_snapshot());
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({
                    "status": false,
                    "error": scrub_secrets_in_text(&e.to_string(), &secrets),
                }),
            )
        }
    }
}

pub(super) async fn handle_rss_preview(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let feed = if params.contains_key("uri")
        || params.contains_key("uris")
        || params.contains_key("filters_json")
    {
        match parse_rss_feed_from_params(engine, params) {
            Ok(f) => f,
            Err(msg) => {
                return (
                    StatusCode::BAD_REQUEST,
                    json!({ "status": false, "error": msg }),
                );
            }
        }
    } else {
        let name = params
            .get("name")
            .or_else(|| params.get("value"))
            .map(|s| s.trim())
            .unwrap_or("");
        let cfg = engine.config_snapshot();
        match cfg
            .rss_feeds
            .into_iter()
            .find(|f| f.name.eq_ignore_ascii_case(name))
        {
            Some(f) => f,
            None => {
                return (
                    StatusCode::BAD_REQUEST,
                    json!({ "status": false, "error": format!("RSS feed '{name}' not found") }),
                );
            }
        }
    };

    let mut secrets = collect_config_secrets(&engine.config_snapshot());
    for u in feed.effective_uris() {
        secrets.extend(collect_url_secret_values(&u));
    }
    secrets.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    secrets.dedup();

    match engine.preview_rss_feed(&feed).await {
        Ok(mut report) => {
            for item in &mut report.items {
                item.guid = sanitize_upstream_field(&item.guid, &secrets);
                item.title = sanitize_upstream_field(&item.title, &secrets);
                item.category = sanitize_upstream_field(&item.category, &secrets);
                item.warnings = item
                    .warnings
                    .iter()
                    .map(|w| scrub_secrets_in_text(w, &secrets))
                    .collect();
            }
            report.url_errors = report
                .url_errors
                .into_iter()
                .map(|(u, e)| {
                    (
                        scrub_secrets_in_text(&redact_url_secrets(&u), &secrets),
                        scrub_secrets_in_text(&e, &secrets),
                    )
                })
                .collect();
            (StatusCode::OK, json!({ "status": true, "preview": report }))
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "status": false, "error": scrub_secrets_in_text(&e.to_string(), &secrets) }),
        ),
    }
}

pub(super) async fn handle_rss_read(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
    force_download: bool,
) -> (StatusCode, Value) {
    let name = params
        .get("name")
        .or_else(|| params.get("value"))
        .map(|s| s.trim())
        .unwrap_or("");
    if name.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing RSS feed 'name'" }),
        );
    }
    let secrets = collect_config_secrets(&engine.config_snapshot());
    match engine.poll_single_rss_feed(name, force_download).await {
        Ok(mut rep) => {
            rep.feeds_failed = rep
                .feeds_failed
                .into_iter()
                .map(|(n, e)| (n, scrub_secrets_in_text(&e, &secrets)))
                .collect();
            rep.warnings = rep
                .warnings
                .into_iter()
                .map(|w| scrub_secrets_in_text(&w, &secrets))
                .collect();
            rep.items_enqueued = rep
                .items_enqueued
                .into_iter()
                .map(|(f, t, id)| (f, sanitize_upstream_field(&t, &secrets), id))
                .collect();
            (StatusCode::OK, json!({ "status": true, "report": rep }))
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": scrub_secrets_in_text(&e.to_string(), &secrets) }),
        ),
    }
}

pub(super) fn handle_rss_clear_downloaded(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let name = params
        .get("name")
        .or_else(|| params.get("value"))
        .map(|s| s.trim())
        .unwrap_or("");
    match engine.clear_rss_feed_history(name) {
        Ok(cleared) => (
            StatusCode::OK,
            json!({ "status": true, "feed": name, "cleared": cleared }),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "status": false, "error": e.to_string() }),
        ),
    }
}

pub(super) fn handle_rss_items(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let name = params
        .get("name")
        .or_else(|| params.get("value"))
        .map(|s| s.trim())
        .unwrap_or("");
    let secrets = collect_config_secrets(&engine.config_snapshot());
    match engine.list_rss_items(name) {
        Ok(items) => {
            let safe: Vec<Value> = items
                .into_iter()
                .map(|it| {
                    json!({
                        "feed_name": it.feed_name,
                        "guid": sanitize_upstream_field(&it.guid, &secrets),
                        "title": sanitize_upstream_field(&it.title, &secrets),
                        "url": scrub_secrets_in_text(&redact_url_secrets(&it.url), &secrets),
                        "pub_date": it.pub_date,
                        "size_bytes": it.size_bytes,
                        "category": sanitize_upstream_field(&it.category, &secrets),
                        "status": it.status,
                        "nzo_id": it.nzo_id,
                    })
                })
                .collect();
            (StatusCode::OK, json!({ "status": true, "items": safe }))
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "status": false, "error": scrub_secrets_in_text(&e.to_string(), &secrets) }),
        ),
    }
}

fn parse_rss_feed_from_params(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> std::result::Result<RssFeedConfig, String> {
    let name = params
        .get("name")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing RSS feed 'name'".to_string())?;
    let cfg_snap = engine.config_snapshot();
    let existing = cfg_snap
        .rss_feeds
        .iter()
        .find(|f| f.name.eq_ignore_ascii_case(name));
    let prev_uris: Vec<String> = existing.map(|f| f.effective_uris()).unwrap_or_default();

    let raw_uris = params
        .get("uris")
        .or_else(|| params.get("uri"))
        .map(|s| s.trim())
        .unwrap_or("");
    let mut url_list: Vec<String> = if raw_uris.is_empty() {
        prev_uris
    } else {
        let submitted: Vec<String> = raw_uris
            .split('\n')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        rehydrate_rss_urls_strict(&submitted, &prev_uris)?
    };
    if url_list.is_empty() {
        return Err("At least one RSS feed URL is required".into());
    }
    let primary_uri = url_list.remove(0);

    let filters: Vec<RssFilterRule> = if let Some(fj) = params.get("filters_json") {
        if fj.trim().is_empty() {
            Vec::new()
        } else {
            let parsed: Vec<Value> =
                serde_json::from_str(fj).map_err(|e| format!("Invalid filters_json: {e}"))?;
            let mut rules = Vec::with_capacity(parsed.len());
            for v in &parsed {
                rules.push(parse_rss_filter_value(v)?);
            }
            rules
        }
    } else {
        existing.map(|f| f.filters.clone()).unwrap_or_default()
    };

    Ok(RssFeedConfig {
        name: name.to_string(),
        uri: primary_uri,
        uris: url_list,
        enabled: parse_bool_opt(params.get("enabled"))
            .unwrap_or_else(|| existing.map(|f| f.enabled).unwrap_or(true)),
        category: params
            .get("category")
            .or_else(|| params.get("cat"))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && s != "*")
            .or_else(|| {
                if params.contains_key("category") || params.contains_key("cat") {
                    None
                } else {
                    existing.and_then(|f| f.category.clone())
                }
            }),
        pp: params
            .get("pp")
            .and_then(|s| s.trim().parse::<i32>().ok())
            .and_then(PostProcessLevel::from_i32)
            .or_else(|| {
                if params.contains_key("pp") {
                    None
                } else {
                    existing.and_then(|f| f.pp)
                }
            }),
        script: params
            .get("script")
            .map(|s| s.trim().to_string())
            .filter(|s| {
                !s.is_empty()
                    && !s.eq_ignore_ascii_case("none")
                    && !s.eq_ignore_ascii_case("default")
            })
            .or_else(|| {
                if params.contains_key("script") {
                    None
                } else {
                    existing.and_then(|f| f.script.clone())
                }
            }),
        priority: params
            .get("priority")
            .and_then(|s| s.trim().parse::<i32>().ok())
            .and_then(Priority::from_i32)
            .or_else(|| {
                if params.contains_key("priority") {
                    None
                } else {
                    existing.and_then(|f| f.priority)
                }
            }),
        filters,
        dupe_by_media: parse_optional_bool_strict(params, "dupe_by_media")?
            .unwrap_or_else(|| existing.is_some_and(|f| f.dupe_by_media)),
        dupe_score: params
            .get("dupe_score")
            .map(|v| v.trim().parse::<i32>())
            .transpose()
            .map_err(|_| "Invalid dupe_score")?
            .unwrap_or_else(|| existing.map_or(0, |f| f.dupe_score)),
        poll_minutes: match params.get("poll_minutes").map(|s| s.trim()) {
            None => existing.map_or(0, |f| f.poll_minutes),
            Some("" | "0") => 0,
            Some(raw) => raw
                .parse::<u16>()
                .ok()
                .filter(|v| u64::from(*v) >= nzbrush_core::config::MIN_RECOMMENDED_RSS_RATE_MINS)
                .ok_or("Invalid poll_minutes")?,
        },
        download_initial: parse_bool_opt(params.get("download_initial"))
            .unwrap_or_else(|| existing.is_some_and(|f| f.download_initial)),
        category_source: match params.get("category_source") {
            None => existing.map(|f| f.category_source).unwrap_or_default(),
            Some(v) => serde_json::from_value(json!(v)).map_err(|_| "Invalid category_source")?,
        },
        is_cart: parse_bool_opt(params.get("is_cart"))
            .unwrap_or_else(|| existing.map(|f| f.is_cart).unwrap_or(false)),
        cert_verification: match params.get("cert_verification") {
            Some(v) => parse_bool_opt(Some(v)).ok_or("Invalid cert_verification")?,
            None => existing.is_none_or(|f| f.cert_verification),
        },
        feed_script: match params.get("feed_script") {
            Some(value) if value.trim().is_empty() || value.eq_ignore_ascii_case("none") => None,
            Some(value) => {
                let value = value.trim();
                nzbrush_engine::scripts::resolve_script_path(&cfg_snap, value)
                    .map_err(|_| "Invalid feed script")?;
                Some(value.to_owned())
            }
            None => existing.and_then(|f| f.feed_script.clone()),
        },
        allow_duplicates: parse_bool_opt(params.get("allow_duplicates"))
            .unwrap_or_else(|| existing.map(|f| f.allow_duplicates).unwrap_or(false)),
    })
}

/// A rule's number, sent as a JSON number or, by the native editors, as text.
fn rule_int(v: &Value) -> Option<i64> {
    v.as_i64()
        .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
}

/// Null, or blank text: the rule leaves this unset.
fn rule_value_blank(v: &Value) -> bool {
    v.is_null() || v.as_str().is_some_and(|s| s.trim().is_empty())
}

fn parse_rss_filter_value(v: &Value) -> std::result::Result<RssFilterRule, String> {
    let action_s = v
        .get("action")
        .and_then(|x| x.as_str())
        .ok_or_else(|| "RSS filter rule missing string 'action'".to_string())?
        .trim()
        .to_ascii_lowercase();
    let action = match action_s.as_str() {
        "accept" => RssFilterAction::Accept,
        "accept_expression" => RssFilterAction::AcceptExpression,
        "reject_expression" => RssFilterAction::RejectExpression,
        "requires_expression" => RssFilterAction::RequiresExpression,
        "options_expression" => RssFilterAction::OptionsExpression,
        "reject" => RssFilterAction::Reject,
        "requires" => RssFilterAction::Requires,
        "requires_cat" => RssFilterAction::RequiresCat,
        "min_size" => RssFilterAction::MinSize,
        "max_size" => RssFilterAction::MaxSize,
        "max_age" => RssFilterAction::MaxAge,
        "from_season_episode" => RssFilterAction::FromSeasonEpisode,
        _ => {
            return Err(format!(
                "Unknown RSS filter action '{action_s}' (expected accept, accept_expression, reject_expression, requires_expression, options_expression, reject, requires, requires_cat, min_size, max_size, max_age, or from_season_episode)"
            ));
        }
    };
    let pattern = v
        .get("pattern")
        .and_then(|x| x.as_str())
        .ok_or_else(|| "RSS filter rule missing string 'pattern'".to_string())?
        .to_string();
    if matches!(
        action,
        RssFilterAction::AcceptExpression
            | RssFilterAction::RejectExpression
            | RssFilterAction::RequiresExpression
            | RssFilterAction::OptionsExpression
    ) {
        nzbrush_engine::rss::validate_rss_rule(&pattern, action)?;
    }
    let dupe_score = v
        .get("dupe_score")
        .filter(|v| !rule_value_blank(v))
        .map(|v| {
            rule_int(v)
                .and_then(|x| i32::try_from(x).ok())
                .ok_or("Invalid rule dupe_score")
        })
        .transpose()?;
    if dupe_score.is_some()
        && !matches!(
            action,
            RssFilterAction::Accept
                | RssFilterAction::AcceptExpression
                | RssFilterAction::OptionsExpression
        )
    {
        return Err("Only accept and options rules support dupe_score".into());
    }
    let dupe_mode = v
        .get("dupe_mode")
        .or_else(|| v.get("dupemode"))
        .filter(|x| !rule_value_blank(x))
        .map(|x| {
            x.as_str()
                .and_then(nzbrush_core::config::DupeMode::parse)
                .ok_or("Invalid dupemode")
        })
        .transpose()?;
    if dupe_mode.is_some()
        && !matches!(
            action,
            RssFilterAction::Accept
                | RssFilterAction::AcceptExpression
                | RssFilterAction::OptionsExpression
        )
    {
        return Err("Only accept and options rules support dupemode".into());
    }
    Ok(RssFilterRule {
        dupe_mode,
        dupe_score,
        action,
        pattern,
        category: v
            .get("category")
            .and_then(|x| x.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && s != "*"),
        pp: v
            .get("pp")
            .and_then(rule_int)
            .and_then(|n| PostProcessLevel::from_i32(n as i32)),
        script: v
            .get("script")
            .and_then(|x| x.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        priority: v
            .get("priority")
            .and_then(rule_int)
            .and_then(|n| Priority::from_i32(n as i32)),
        enabled: v
            .get("enabled")
            .and_then(|x| x.as_bool().or_else(|| parse_bool_opt(x.as_str())))
            .unwrap_or(true),
    })
}

fn parse_optional_bool_strict(
    params: &HashMap<String, String>,
    key: &str,
) -> std::result::Result<Option<bool>, String> {
    match params.get(key) {
        None => Ok(None),
        Some(raw) if raw.trim().is_empty() => Ok(None),
        Some(raw) => parse_bool_opt(Some(raw))
            .map(Some)
            .ok_or_else(|| format!("Invalid boolean value for '{key}'")),
    }
}

/// A byte count, bare or with a unit such as `50M`; blank means none.
fn parse_optional_size_param(
    params: &HashMap<String, String>,
    key: &str,
) -> std::result::Result<Option<u64>, String> {
    match params.get(key) {
        None => Ok(None),
        Some(raw) if raw.trim().is_empty() => Ok(None),
        Some(raw) => super::parse_byte_size_with_units(raw, true)
            .map(Some)
            .ok_or_else(|| format!("Invalid size for '{key}'")),
    }
}

fn parse_optional_u64_param(
    params: &HashMap<String, String>,
    key: &str,
) -> std::result::Result<Option<u64>, String> {
    match params.get(key) {
        None => Ok(None),
        Some(raw) if raw.trim().is_empty() => Ok(None),
        Some(raw) => raw
            .trim()
            .parse::<u64>()
            .map(Some)
            .map_err(|_| format!("Invalid integer value for '{key}'")),
    }
}

fn parse_expected_version_param(
    params: &HashMap<String, String>,
) -> std::result::Result<Option<u64>, String> {
    let ev = parse_optional_u64_param(params, "expected_version")?;
    let cv = parse_optional_u64_param(params, "credential_version")?;
    match (ev, cv) {
        (Some(a), Some(b)) if a != b => Err(
            "Conflicting version parameters: 'expected_version' and 'credential_version' differ"
                .into(),
        ),
        (Some(a), _) => Ok(Some(a)),
        (None, Some(b)) => Ok(Some(b)),
        (None, None) => Ok(None),
    }
}

fn parse_expected_revision_param(
    params: &HashMap<String, String>,
) -> std::result::Result<Option<u64>, String> {
    parse_optional_u64_param(params, "expected_revision")
}

fn parse_api_limit_window_hours_opt(
    params: &HashMap<String, String>,
) -> std::result::Result<Option<u32>, String> {
    match params.get("api_limit_window_hours").map(|s| s.trim()) {
        None | Some("") => Ok(None),
        Some(raw) => {
            let h = raw
                .parse::<u32>()
                .map_err(|_| "Invalid integer value for 'api_limit_window_hours'".to_string())?;
            if !(1..=MAX_INDEXER_API_LIMIT_WINDOW_HOURS).contains(&h) {
                return Err(format!(
                    "API limit window must be between 1 and {MAX_INDEXER_API_LIMIT_WINDOW_HOURS} hours"
                ));
            }
            Ok(Some(h))
        }
    }
}

type ParsedIndexerApiLimit = (Option<Option<u32>>, Option<Option<u32>>);

fn parse_indexer_api_limit_params(
    params: &HashMap<String, String>,
) -> std::result::Result<ParsedIndexerApiLimit, String> {
    match parse_optional_bool_strict(params, "api_limit_enabled")? {
        Some(false) => Ok((Some(None), Some(None))),
        Some(true) => {
            let raw_count = params
                .get("api_limit_count")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    "API call limit ('api_limit_count') is required when API limit is enabled"
                        .to_string()
                })?;
            let count = raw_count
                .parse::<u32>()
                .map_err(|_| "Invalid integer value for 'api_limit_count'".to_string())?;
            if count == 0 {
                return Err("API call limit must be at least 1".to_string());
            }
            let window = parse_api_limit_window_hours_opt(params)?
                .unwrap_or(DEFAULT_INDEXER_API_LIMIT_WINDOW_HOURS);
            Ok((Some(Some(count)), Some(Some(window))))
        }
        None => match params.get("api_limit_count") {
            None => {
                let window = parse_api_limit_window_hours_opt(params)?.map(Some);
                Ok((None, window))
            }
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() || trimmed == "0" {
                    return Ok((Some(None), Some(None)));
                }
                let count = trimmed
                    .parse::<u32>()
                    .map_err(|_| "Invalid integer value for 'api_limit_count'".to_string())?;
                if count == 0 {
                    return Ok((Some(None), Some(None)));
                }
                let window = parse_api_limit_window_hours_opt(params)?.map(Some);
                Ok((Some(Some(count)), window))
            }
        },
    }
}

fn parse_indexer_form_input(
    params: &HashMap<String, String>,
) -> std::result::Result<IndexerFormInput, String> {
    let name = params
        .get("name")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing indexer 'name'".to_string())?
        .to_string();
    let url = params.get("url").cloned();
    let clear_api_key = parse_optional_bool_strict(params, "clear_api_key")?;
    let (key_intent, submitted_masked_key) = parse_indexer_key_intent(
        params.get("api_key").map(String::as_str),
        params.get("key").map(String::as_str),
        clear_api_key,
    )?;
    let enabled = parse_optional_bool_strict(params, "enabled")?;
    let categories = params.get("categories").map(|s| {
        s.split(',')
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty())
            .collect()
    });
    let expected_version = parse_expected_version_param(params)?;
    let expected_revision = parse_expected_revision_param(params)?;
    let use_proxy = parse_optional_bool_strict(params, "use_proxy")?;
    let (api_limit_count, api_limit_window_hours) = parse_indexer_api_limit_params(params)?;

    Ok(IndexerFormInput {
        name,
        url,
        key_intent,
        enabled,
        categories,
        expected_version,
        expected_revision,
        submitted_masked_key,
        use_proxy,
        api_limit_count,
        api_limit_window_hours,
    })
}

fn indexer_mutation_error_response(err: IndexerMutationError) -> (StatusCode, Value) {
    match err {
        IndexerMutationError::Validation(msg) => (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": msg }),
        ),
        IndexerMutationError::Conflict(msg) => (
            StatusCode::CONFLICT,
            json!({ "status": false, "error": msg }),
        ),
        IndexerMutationError::Persistence(msg) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "status": false, "error": redact_urls_in_text(&msg) }),
        ),
    }
}

pub(super) fn handle_set_indexer(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let input = match parse_indexer_form_input(params) {
        Ok(i) => i,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                json!({ "status": false, "error": msg }),
            );
        }
    };
    match engine
        .save_indexer_target_atomic(input, params.get("expected_indexer_id").map(String::as_str))
    {
        Ok(outcome) => {
            let idx = &outcome.indexer;
            let notice = if outcome.key_cleared && outcome.url_changed {
                Some(
                    "Indexer URL changed; previously stored API key was cleared. Re-enter an API key if required.",
                )
            } else if outcome.key_cleared {
                Some("Stored indexer API key was cleared.")
            } else {
                None
            };
            let mut body = json!({
                "status": true,
                "key_cleared": outcome.key_cleared,
                "indexer": {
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
                }
            });
            if let Some(msg) = notice {
                body["notice"] = json!(msg);
            }
            (StatusCode::OK, body)
        }
        Err(err) => indexer_mutation_error_response(err),
    }
}

pub(super) fn handle_del_indexer(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let name = params
        .get("name")
        .or_else(|| params.get("value"))
        .map(|s| s.trim())
        .unwrap_or("");
    let expected_version = match parse_expected_version_param(params) {
        Ok(v) => v,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                json!({ "status": false, "error": msg }),
            );
        }
    };
    let expected_revision = match parse_expected_revision_param(params) {
        Ok(v) => v,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                json!({ "status": false, "error": msg }),
            );
        }
    };
    match engine.remove_indexer_atomic(name, expected_version, expected_revision) {
        Ok(ok) => (StatusCode::OK, json!({ "status": ok })),
        Err(err) => indexer_mutation_error_response(err),
    }
}

pub(super) async fn handle_test_indexer(
    state: &ApiState,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let started = std::time::Instant::now();
    let mut diagnostics = nzbrush_engine::indexer::IndexerTestDiagnostics::default();
    let mut slot = 0;
    let response = run_indexer_test(state, params, &mut diagnostics, &mut slot).await;
    // Only log the typed, bounded trace. The API response, error and form can
    // contain arbitrary user or upstream text. Slot 0 means no saved match.
    let elapsed_ms = started.elapsed().as_millis() as u64;
    let trace = serde_json::to_string(&diagnostics).unwrap_or_default();
    if response.1["status"] == true {
        tracing::info!(component = "indexer", slot, elapsed_ms, diagnostics = %trace, "test_indexer success");
    } else {
        tracing::warn!(component = "indexer", slot, elapsed_ms, api_status = response.0.as_u16(), diagnostics = %trace, "test_indexer failed");
    }
    response
}

async fn run_indexer_test(
    state: &ApiState,
    params: &HashMap<String, String>,
    diagnostics: &mut nzbrush_engine::indexer::IndexerTestDiagnostics,
    slot: &mut usize,
) -> (StatusCode, Value) {
    let engine = &state.engine;
    let input = match parse_indexer_form_input(params) {
        Ok(i) => i,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                json!({ "status": false, "error": msg, "diagnostics": {"stage":"config"} }),
            );
        }
    };
    let cfg_snap = engine.config_snapshot();
    let draft = input
        .target_position(
            &cfg_snap.indexers,
            params.get("expected_indexer_id").map(String::as_str),
        )
        .and_then(|position| {
            let existing = position.map(|n| {
                *slot = n + 1;
                &cfg_snap.indexers[n]
            });
            resolve_indexer_test_draft(existing, &input)
        });
    let idx = match draft {
        Ok(i) => i,
        Err(IndexerPolicyError::Validation(msg)) => {
            return (
                StatusCode::BAD_REQUEST,
                json!({ "status": false, "error": msg, "diagnostics": {"stage":"config"} }),
            );
        }
        Err(IndexerPolicyError::Conflict(msg)) => {
            return (
                StatusCode::CONFLICT,
                json!({ "status": false, "error": msg, "diagnostics": {"stage":"config"} }),
            );
        }
    };
    let mut secrets = collect_indexer_secrets(&cfg_snap.indexers);
    if !idx.api_key.is_empty() && idx.api_key != SECRET_MASK {
        secrets.push(idx.api_key.clone());
    }
    let started = std::time::Instant::now();
    let result = engine
        .test_indexer_with_diagnostics(&idx, diagnostics)
        .await;
    let elapsed_ms = started.elapsed().as_millis() as u64;
    match result {
        Ok(res) => {
            let post_cfg = engine.config_snapshot();
            secrets.extend(collect_indexer_secrets(&post_cfg.indexers));
            secrets.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
            secrets.dedup();
            let scrubbed_caps = res.caps.map(|caps| scrub_indexer_caps(caps, &secrets));

            // Warm IndexerCapsCache when testing a saved indexer whose identity, revision,
            // credential_version, URL, and API key still match the live configuration.
            if !idx.id.is_empty() {
                let matches_live = post_cfg.indexers.iter().any(|cur| {
                    cur.id == idx.id
                        && cur.revision == idx.revision
                        && cur.credential_version == idx.credential_version
                        && cur.url == idx.url
                        && cur.api_key == idx.api_key
                });
                if matches_live {
                    let key = IndexerCapsCacheKey {
                        indexer_id: idx.id.clone(),
                        revision: idx.revision,
                        credential_version: idx.credential_version,
                    };
                    let mut cache = state.indexer_caps_cache().lock();
                    cache.insert(
                        key,
                        CachedIndexerCaps {
                            caps: scrubbed_caps.clone(),
                        },
                    );
                }
            }

            let msg = if let Some(ref caps) = scrubbed_caps {
                match (caps.max_limit, caps.categories.len()) {
                    (Some(max), n) if n > 0 => format!(
                        "Indexer '{}' reachable (max limit {max}, {n} categories in {} ms)",
                        idx.name, res.latency_ms
                    ),
                    (Some(max), _) => format!(
                        "Indexer '{}' reachable (max limit {max} in {} ms)",
                        idx.name, res.latency_ms
                    ),
                    (None, n) if n > 0 => format!(
                        "Indexer '{}' reachable ({n} categories in {} ms)",
                        idx.name, res.latency_ms
                    ),
                    _ => format!("Indexer '{}' reachable ({} ms)", idx.name, res.latency_ms),
                }
            } else {
                format!(
                    "Indexer '{}' reachable ({} sample items in {} ms)",
                    idx.name, res.items_found, res.latency_ms
                )
            };
            let mut payload = json!({
                "status": true,
                "diagnostics": diagnostics,
                "items_found": res.items_found,
                "latency_ms": res.latency_ms,
                "message": scrub_secrets_in_text(&msg, &secrets),
            });
            if let Some(caps) = scrubbed_caps {
                payload["caps"] = serde_json::to_value(caps).unwrap_or(Value::Null);
            }
            (StatusCode::OK, payload)
        }
        Err(err) => {
            let mut payload = json!({
                "status": false,
                "diagnostics": diagnostics,
                "latency_ms": elapsed_ms,
                "error": scrub_secrets_in_text(&err, &secrets),
            });
            if let Some(info) = diagnostics
                .connection
                .as_ref()
                .filter(|_| parse_bool_opt(params.get("response_preview")).unwrap_or(false))
            {
                secrets.extend(collect_config_secrets(&cfg_snap));
                secrets.extend(collect_url_secret_values(&idx.url));
                let (headers, excerpts) = info.response_preview(&secrets);
                payload["response_preview"] = json!({ "headers": headers, "excerpts": excerpts });
            }
            (StatusCode::OK, payload)
        }
    }
}
