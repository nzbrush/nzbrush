//! Administrative JSON-RPC adapters. Never substitute saved credentials into caller-provided endpoints.
use super::*;
use nzbrush_core::config::{Config, ServerConfig, TlsVerifyLevel};

pub(super) fn mode(method: &str) -> Option<&'static str> {
    Some(match method {
        "sysinfo" | "systemhealth" => "status",
        "logscript" | "logupdate" => "get_logs",
        "loadextensions" => "get_scripts",
        "servervolumes" => "server_stats",
        "resetservervolume" => "reset_server_stats",
        "editserver" => "set_server",
        "testserver" => "test_server",
        "configtemplates" => "get_config",
        "viewfeed" => "rss_items",
        "previewfeed" => "rss_preview",
        _ => return None,
    })
}

pub(super) async fn run(
    state: &ApiState,
    cfg: &Config,
    method: &str,
    args: &[Value],
    epoch: u64,
) -> Option<Value> {
    let engine = state.engine.clone();
    match (method, args) {
        ("loadextensions", [Value::Bool(false)]) => Some(state.aux.startup_extensions.clone()),
        ("sysinfo", []) => Some(diagnostics::info()),
        ("systemhealth", []) | ("loadextensions", [Value::Bool(true)]) => {
            let cfg = cfg.clone();
            let health = method == "systemhealth";
            tokio::task::spawn_blocking(move || {
                if health {
                    diagnostics::health(&cfg)
                } else {
                    diagnostics::extensions(&cfg)
                }
            })
            .await
            .ok()
        }
        ("logscript" | "logupdate", [from, last]) if inspect::valid("log", args) => {
            // NZBrush has no integrated updater or update log.
            if method == "logupdate" {
                return Some(json!([]));
            }
            let from = from.as_u64()?;
            let last = last.as_u64()?;
            let entries = tokio::task::spawn_blocking(move || {
                engine.state_store().script_outcomes(from, last)
            })
            .await
            .ok()?
            .ok()?;
            Some(Value::Array(entries.into_iter().map(|(id,time,code)|json!({"ID":id,"Time":time,"Kind":"INFO","Text":format!("Script exited with code {code}")})).collect()))
        }
        ("configtemplates", [] | [Value::Bool(_)]) => Some(
            json!([{"Name":"","DisplayName":"NZBrush","Template":"### DOWNLOAD ###\n# Download limit in KiB/s (0 disables throttling).\nDownloadRate=0\n"}]),
        ),
        ("testserver", [host, port, user, pass, tls, cipher, timeout, verify]) => {
            let host = host.as_str()?;
            if host.is_empty()
                || host.len() > 255
                || host
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control() || "/@?#".contains(c))
            {
                return None;
            }
            for field in [user, pass, cipher] {
                let v = field.as_str()?;
                if v.len() > 1024 || v.chars().any(char::is_control) {
                    return None;
                }
            }
            let port = u16::try_from(port.as_u64()?).ok()?;
            if port == 0 || pass.as_str()? == nzbrush_core::config::SECRET_MASK || pass == "***" {
                return None;
            }
            let candidate = ServerConfig {
                name: "rpc-test".into(),
                host: host.into(),
                port,
                username: user.as_str()?.into(),
                password: pass.as_str()?.into(),
                ssl: tls.as_bool()?,
                ssl_ciphers: cipher.as_str()?.into(),
                timeout_secs: timeout.as_u64()?.clamp(2, 15),
                ssl_verify: match verify.as_u64()? {
                    0 => TlsVerifyLevel::Disabled,
                    1 => TlsVerifyLevel::Minimal,
                    2 => TlsVerifyLevel::Medium,
                    _ => return None,
                },
                ..Default::default()
            };
            let r = engine.test_server_connection(&candidate).await;
            Some(json!(if r.ok { "" } else { "Connection failed" }))
        }
        ("editserver", [Value::Array(rows)]) => {
            if rows.is_empty() || rows.len() > cfg.servers.len() {
                return None;
            }
            let mut changes = std::collections::BTreeMap::new();
            for row in rows {
                let id = usize::try_from(row["ID"].as_u64()?).ok()?.checked_sub(1)?;
                if row.as_object()?.len() != 2
                    || changes
                        .insert(cfg.servers.get(id)?.name.clone(), row["Active"].as_bool()?)
                        .is_some()
                {
                    return None;
                }
            }
            tokio::task::spawn_blocking(move || {
                use nzbrush_core::error::NzbError;
                let saved = engine.try_update_config_with(|c| {
                    if c.config_lock || engine.auth_epoch() != epoch {
                        return Err(NzbError::Config("Access denied".into()));
                    }
                    let mut updates = vec![];
                    for (name, active) in changes {
                        let s = c
                            .servers
                            .iter_mut()
                            .find(|s| s.name == name)
                            .ok_or_else(|| NzbError::Config("Server changed".into()))?;
                        s.enabled = active;
                        updates.push(s.clone());
                    }
                    Ok(updates)
                });
                let Ok(servers) = saved else {
                    return json!(false);
                };
                for server in servers {
                    engine.sync_configured_server(&server.name);
                }
                json!(true)
            })
            .await
            .ok()
        }
        ("servervolumes", []) | ("resetservervolume", [_, _]) => {
            let reset = if let [id, kind] = args {
                let n = id.as_i64()?;
                if !kind.as_str()?.eq_ignore_ascii_case("CUSTOM")
                    || n < -1
                    || n > cfg.servers.len() as i64
                {
                    return None;
                }
                Some(n)
            } else {
                None
            };
            let names = cfg.servers.iter().map(|s| s.name.clone()).collect();
            tokio::task::spawn_blocking(move || volumes(&engine, names, reset))
                .await
                .ok()?
        }
        ("viewfeed", [id, Value::Bool(all)]) => {
            let feed = cfg
                .rss_feeds
                .get(usize::try_from(id.as_u64()?).ok()?.checked_sub(1)?)?
                .clone();
            let all = *all;
            let secrets = rpc_secrets(cfg);
            tokio::task::spawn_blocking(move || {
                let records = engine.list_rss_items(&feed.name).ok()?;
                let rows = records
                    .into_iter()
                    .map(|r| nzbrush_engine::engine::RssPreviewItem {
                        title: r.title,
                        category: r.category,
                        size_bytes: r.size_bytes,
                        pub_date: r.pub_date,
                        decision: r.status,
                        guid: String::new(),
                        matched_rule_index: None,
                        effective_category: feed.category.clone(),
                        effective_priority: feed.priority.map(|p| p.label().into()),
                        effective_pp: None,
                        effective_script: None,
                        warnings: vec![],
                    })
                    .collect();
                Some(feed_rows(rows, all, &secrets))
            })
            .await
            .ok()?
        }
        ("previewfeed", _) => {
            let (feed, all) = preview(args)?;
            let report = engine.preview_rss_feed(&feed).await.ok()?;
            if !report.url_errors.is_empty() && report.items.is_empty() {
                return None;
            }
            Some(feed_rows(report.items, all, &rpc_secrets(cfg)))
        }
        _ => None,
    }
}

fn volumes(engine: &NzbEngine, names: Vec<String>, reset: Option<i64>) -> Option<Value> {
    let _guard = engine.volume_guard();
    let stats = engine.server_stats();
    let now = jiff::Timestamp::now().as_second();
    let store = engine.state_store();
    let mut counters = vec![(String::new(), 0u64, 0u64)];
    for name in names {
        let stat = stats.iter().find(|s| s.server_name == name);
        let total = stat.map_or(0, |s| s.bytes_total);
        let day = stat.map_or(0, |s| s.bytes_day);
        counters[0].1 = counters[0].1.saturating_add(total);
        counters[0].2 = counters[0].2.saturating_add(day);
        counters.push((name, total, day));
    }
    if let Some(id) = reset {
        let values = counters
            .into_iter()
            .enumerate()
            .filter(|(i, _)| id == -1 || *i as i64 == id)
            .map(|(_, (name, total, _))| (name, total))
            .collect::<Vec<_>>();
        return Some(json!(store.rpc_reset_volumes(&values, now).is_ok()));
    }
    let mut rows = vec![];
    for (id, (name, total, day)) in counters.into_iter().enumerate() {
        let since = store
            .get_state_meta_i64(&format!("rpc_reset:{name}"))
            .ok()?
            .unwrap_or_default();
        let base = store
            .get_state_meta_i64(&format!("rpc_volume:{name}"))
            .ok()?
            .unwrap_or_default() as u64;
        let mut daily = json!({});
        sizes(&mut daily, "Size", day);
        let mut row = json!({"ServerID":id,"DataTime":now,"CustomTime":since,"BytesPerDays":[daily],"FirstDay":now/86400,"DaySlot":0,"BytesPerHours":[],"BytesPerMinutes":[],"BytesPerSeconds":[]});
        sizes(&mut row, "TotalSize", total);
        sizes(
            &mut row,
            "CustomSize",
            total.checked_sub(base).unwrap_or(total),
        );
        rows.push(row);
    }
    Some(json!(rows))
}

fn preview(args: &[Value]) -> Option<(nzbrush_core::config::RssFeedConfig, bool)> {
    use nzbrush_core::config::{FeedOptions, Priority, RssCategorySource, RssFeedConfig};
    let (name, url, filter, backlog, pause, category, priority, all, source) = match args {
        [id, name, url, filter, backlog, pause, category, priority, interval, script, all, ttl, cache, source @ ..]
            if source.len() <= 1 =>
        {
            id.as_u64()?;
            interval.as_u64()?;
            ttl.as_u64()?;
            cache.as_str()?;
            if !script.as_str()?.is_empty() {
                return None;
            }
            let source = match source.first() {
                Some(v) => v.as_str()?,
                None => "NZBFile",
            };
            (
                name,
                url,
                filter,
                backlog.as_bool()?,
                pause,
                category,
                priority,
                all,
                source,
            )
        }
        [name, url, filter, pause, category, priority, all, ttl, cache] => {
            ttl.as_u64()?;
            cache.as_str()?;
            (
                name, url, filter, true, pause, category, priority, all, "NZBFile",
            )
        }
        _ => return None,
    };
    let uri = url.as_str()?;
    let parsed = url::Url::parse(uri).ok()?;
    if !matches!(parsed.scheme(), "http" | "https")
        || !parsed.has_host()
        || uri.len() > 8192
        || name.as_str()?.len() > 256
        || category.as_str()?.len() > 256
    {
        return None;
    }
    let filter = filter.as_str()?.trim();
    if filter.len() > 8192 {
        return None;
    }
    let mut filters = vec![];
    for line in (if filter.is_empty() { "*" } else { filter })
        .split('%')
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let rule = nzbrush_core::migrate::parse_nzbget_rule(line)?;
        nzbrush_engine::rss::validate_rss_rule(&rule.pattern, rule.action).ok()?;
        filters.push(rule);
    }
    let category_source = match source.to_ascii_lowercase().as_str() {
        "auto" => RssCategorySource::NzbFirst,
        "feedfile" => RssCategorySource::FeedOnly,
        "nzbfile" => RssCategorySource::NzbOnly,
        _ => return None,
    };
    let priority = FeedOptions::priority_level(i32::try_from(priority.as_i64()?).ok()?);
    Some((
        RssFeedConfig {
            name: name.as_str()?.into(),
            uri: uri.into(),
            uris: vec![],
            enabled: true,
            cert_verification: true,
            feed_script: None,
            category: category
                .as_str()
                .filter(|c| !c.is_empty())
                .map(str::to_string),
            category_source,
            pp: None,
            script: None,
            priority: Some(if pause.as_bool()? {
                Priority::Paused
            } else {
                priority
            }),
            poll_minutes: 0,
            download_initial: !backlog,
            filters,
            dupe_by_media: false,
            dupe_score: 0,
            is_cart: false,
            allow_duplicates: false,
        },
        all.as_bool()?,
    ))
}

fn feed_rows(
    items: Vec<nzbrush_engine::engine::RssPreviewItem>,
    all: bool,
    secrets: &[String],
) -> Value {
    let clean = |s: &str| {
        nzbrush_core::logging::redact_braced_passwords(&scrub_secrets_in_text(s, secrets))
    };
    let mut rows = vec![];
    for item in items {
        let (decision, status) = match item.decision.as_str() {
            "downloaded" => ("ACCEPTED", "FETCHED"),
            "initial_skip_matched" => ("ACCEPTED", "BACKLOG"),
            "matched" => ("ACCEPTED", "NEW"),
            "rejected" | "initial_skip_rejected" => ("REJECTED", "BACKLOG"),
            _ => ("IGNORED", "BACKLOG"),
        };
        if !all && decision != "ACCEPTED" {
            continue;
        }
        let p = item.effective_priority.as_deref();
        let priority = match p {
            Some("Force") => 900,
            Some("High") => 50,
            Some("Low") => -50,
            _ => 0,
        };
        let mut row = json!({"Title":clean(&item.title),"Filename":"","URL":"","Time":item.pub_date,"Category":clean(&item.category),
            "AddCategory":clean(item.effective_category.as_deref().unwrap_or_default()),"PauseNzb":p==Some("Paused"),"Priority":priority,
            "Match":decision,"Status":status,"Rule":item.matched_rule_index.map_or(0,|n|n+1)});
        sizes(&mut row, "Size", item.size_bytes);
        rows.push(row)
    }
    json!(rows)
}

#[test]
fn feed_preview_rejects_scripts_and_never_exports_resource_urls() {
    let mut params = json!([
        0,
        "demo",
        "https://example.invalid/rss",
        "A: *",
        true,
        false,
        "tv",
        0,
        15,
        "",
        true,
        0,
        ""
    ]);
    assert!(preview(params.as_array().unwrap()).is_some());
    params[9] = json!("unsafe");
    assert!(preview(params.as_array().unwrap()).is_none());
    let item = nzbrush_engine::engine::RssPreviewItem {
        guid: "private".into(),
        title: "name secret".into(),
        category: "TV".into(),
        size_bytes: 123,
        pub_date: 100,
        decision: "matched".into(),
        matched_rule_index: Some(0),
        effective_category: None,
        effective_priority: None,
        effective_pp: None,
        effective_script: None,
        warnings: vec![],
    };
    let rows = feed_rows(vec![item], false, &["secret".to_owned()]);
    assert_eq!(rows[0]["Rule"], 1);
    assert_eq!(rows[0]["SizeLo"], 123);
    assert!(!rows.to_string().contains("private"));
    assert!(!rows.to_string().contains("secret"));
}

#[tokio::test]
async fn custom_baselines_follow_total_resets_only() {
    let api = crate::handlers::tests::TestApiHarness::new(false).await;
    let store = api.engine.state_store();
    store
        .rpc_reset_volumes(
            &[
                ("sim1".into(), 100),
                ("other".into(), 20),
                (String::new(), 120),
            ],
            1,
        )
        .unwrap();
    for scope in ["day", "week", "month"] {
        api.engine.reset_server_stats(Some("sim1"), scope);
        assert_eq!(
            store.get_state_meta_i64("rpc_volume:sim1").unwrap(),
            Some(100)
        );
        assert_eq!(store.get_state_meta_i64("rpc_volume:").unwrap(), Some(120));
    }
    api.engine.reset_server_stats(Some("sim1"), "all");
    assert_eq!(
        store.get_state_meta_i64("rpc_volume:sim1").unwrap(),
        Some(0)
    );
    assert_eq!(store.get_state_meta_i64("rpc_volume:").unwrap(), Some(0));
    assert_eq!(
        store.get_state_meta_i64("rpc_volume:other").unwrap(),
        Some(20)
    );
    assert!(store.get_state_meta_i64("rpc_reset:sim1").unwrap().unwrap() > 1);
    store.rpc_reset_volumes(&[("sim1".into(), 300)], 1).unwrap();
    api.engine.reset_server_stats(None, "all");
    assert_eq!(
        store.get_state_meta_i64("rpc_volume:sim1").unwrap(),
        Some(0)
    );
}
