use super::*;
fn priority(raw: &str) -> Option<Priority> {
    Some(match raw.parse::<i32>().ok()? {
        900.. => Priority::Force,
        1..=899 => Priority::High,
        0 => Priority::Normal,
        _ => Priority::Low,
    })
}
fn rule(line: &str) -> Option<RssFilterRule> {
    let mut rule = RssFilterRule {
        action: RssFilterAction::AcceptExpression,
        pattern: String::new(),
        enabled: true,
        priority: None,
        pp: None,
        category: None,
        script: None,
        dupe_score: None,
        dupe_mode: None,
    };
    let mut pattern = line;
    if let Some((head, tail)) = line.split_once([':', '(']) {
        let action = match head.trim().to_ascii_lowercase().as_str() {
            "a" | "accept" => Some(RssFilterAction::AcceptExpression),
            "r" | "reject" => Some(RssFilterAction::RejectExpression),
            "q" | "require" => Some(RssFilterAction::RequiresExpression),
            "o" | "options" => Some(RssFilterAction::OptionsExpression),
            _ => None,
        };
        if let Some(action) = action {
            rule.action = action;
            pattern = tail;
            if line[head.len()..].starts_with('(') {
                let (opts, rest) = tail.split_once(')')?;
                pattern = rest.trim_start().strip_prefix(':')?;
                let mut pause = false;
                for opt in opts.split(',').map(str::trim) {
                    let (k, v) = opt.split_once(':').unwrap_or(("category", opt));
                    let v = v.trim();
                    match k.trim().to_ascii_lowercase().as_str() {
                        "category" | "cat" | "c" if !v.is_empty() => rule.category = Some(v.into()),
                        "priority" | "pr" | "r" => rule.priority = Some(priority(v)?),
                        "pause" | "p" => {
                            pause = match v.to_ascii_lowercase().as_str() {
                                "y" => true,
                                "n" => false,
                                _ => parse_ini_bool_checked(v)?,
                            };
                        }
                        "dupescore" | "ds" | "s" => rule.dupe_score = Some(v.parse().ok()?),
                        "dupemode" | "dm" | "m" => {
                            rule.dupe_mode = Some(match v.to_ascii_lowercase().as_str() {
                                "s" => DupeMode::Score,
                                "a" => DupeMode::All,
                                "f" => DupeMode::Force,
                                _ => DupeMode::parse(v)?,
                            })
                        }
                        _ => return None,
                    }
                }
                if pause {
                    rule.priority = Some(Priority::Paused);
                }
            }
        }
    }
    if pattern.trim().is_empty() {
        return None;
    }
    rule.pattern = format!("nzbget:{}", pattern.trim());
    Some(rule)
}

pub(super) fn feed(id: u32, f: &Fields, cfg: &mut Config, r: &mut MigrationReport) {
    let url = get(f, "url");
    if !url::Url::parse(url).is_ok_and(|u| matches!(u.scheme(), "http" | "https") && u.has_host())
        || url.contains("${")
    {
        r.warnings.push(format!("Skipped invalid Feed{id}"));
        return;
    }
    let mut name = get(f, "name").to_owned();
    if name.is_empty() {
        name = format!("Feed{id}")
    }
    if cfg
        .rss_feeds
        .iter()
        .any(|old| old.name.eq_ignore_ascii_case(&name))
    {
        r.warnings.push(format!("Skipped duplicate Feed{id}"));
        return;
    }
    let poll_minutes = ini_parsed(f, "interval", 15u16);
    let filter = get(f, "filter");
    let mut enabled = poll_minutes != 0;
    let filters = if filter.is_empty() {
        vec![rule("*").unwrap()]
    } else {
        filter
            .split('%')
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with('#'))
            .map(rule)
            .collect::<Option<Vec<_>>>()
            .unwrap_or_else(|| {
                enabled = false;
                r.warnings
                    .push(format!("Feed{id} disabled: unsupported filter"));
                Vec::new()
            })
    };
    let cert_verification = !get(f, "certverification").eq_ignore_ascii_case("none");
    if !cert_verification {
        r.warnings
            .push(format!("Feed{id} does not verify TLS certificates"))
    }
    if !get(f, "extensions").is_empty() {
        enabled = false;
        r.warnings
            .push(format!("Feed{id} disabled: review skipped extensions"))
    }
    cfg.rss_feeds.push(RssFeedConfig {
        name: name.clone(),
        uri: url.into(),
        uris: vec![],
        enabled,
        cert_verification,
        feed_script: None,
        category: f.get("category").filter(|s| !s.is_empty()).cloned(),
        category_source: match get(f, "categorysource").to_ascii_lowercase().as_str() {
            "feedfile" => RssCategorySource::FeedOnly,
            "auto" => RssCategorySource::NzbFirst,
            _ => RssCategorySource::NzbOnly,
        },
        pp: None,
        script: None,
        priority: if ini_bool(f, "pausenzb", false) {
            Some(Priority::Paused)
        } else {
            priority(get(f, "priority"))
        },
        poll_minutes,
        download_initial: !ini_bool(f, "backlog", true),
        dupe_by_media: filters
            .iter()
            .any(|v| v.dupe_score.is_some() || v.dupe_mode.is_some()),
        dupe_score: 0,
        filters,
        is_cart: false,
        allow_duplicates: false,
    });
    r.imported_rss_feeds.push(name);
}

fn days(input: &str) -> Option<Vec<u8>> {
    let mut days = Vec::new();
    for part in list(input) {
        let (lo, hi) = part.split_once('-').unwrap_or((&part, &part));
        let lo = lo.trim().parse::<u8>().ok()?;
        let hi = hi.trim().parse::<u8>().ok()?;
        if !(1..=7).contains(&lo) || !(lo..=7).contains(&hi) {
            return None;
        }
        days.extend(lo..=hi);
    }
    days.sort_unstable();
    days.dedup();
    Some(days)
}
fn actions(f: &Fields, servers: &HashMap<String, String>) -> Option<Vec<ScheduleAction>> {
    let param = get(f, "param");
    let action = get(f, "command").to_ascii_lowercase();
    let act = match action.as_str() {
        "pausedownload" => ScheduleAction::PauseDownload,
        "unpausedownload" => ScheduleAction::ResumeDownload,
        "pausepostprocess" => ScheduleAction::PausePostProc,
        "unpausepostprocess" => ScheduleAction::ResumePostProc,
        "downloadrate" => ScheduleAction::SpeedLimit {
            bps: param.parse::<u64>().ok()?.checked_mul(1024)?,
        },
        "fetchfeed" if matches!(param, "" | "*" | "0") => ScheduleAction::ReadRss,
        "activateserver" | "deactivateserver" => {
            return list(param)
                .iter()
                .map(|name| {
                    let server = servers.get(&name.to_ascii_lowercase())?.clone();
                    Some(if action == "activateserver" {
                        ScheduleAction::EnableServer { server }
                    } else {
                        ScheduleAction::DisableServer { server }
                    })
                })
                .collect()
        }
        _ => return None,
    };
    Some(vec![act])
}
fn tasks(id: u32, f: &Fields, servers: &HashMap<String, String>) -> Option<Vec<ScheduleItem>> {
    let days = days(get(f, "weekdays"))?;
    let actions = actions(f, servers)?;
    let mut items = Vec::new();
    for time in list(get(f, "time")) {
        let (hour, minute) = time.split_once(':')?;
        let minute = minute.parse::<u8>().ok().filter(|&m| m < 60)?;
        let hours = if hour == "*" {
            0..=23
        } else {
            let h = hour.parse::<u8>().ok().filter(|&h| h < 24)?;
            h..=h
        };
        for h in hours {
            for action in &actions {
                if items.len() >= 256 {
                    return None;
                }
                items.push(ScheduleItem {
                    id: format!("nzbget-{id}-{}", items.len() + 1),
                    enabled: true,
                    days: days.clone(),
                    hour: h,
                    minute,
                    priority: 0,
                    action: action.clone(),
                });
            }
        }
    }
    (!items.is_empty()).then_some(items)
}
pub(super) fn task(
    id: u32,
    f: &Fields,
    servers: &HashMap<String, String>,
    cfg: &mut Config,
    r: &mut MigrationReport,
) {
    if let Some(items) =
        tasks(id, f, servers).filter(|items| items.len() + cfg.schedules.len() <= 1024)
    {
        r.imported_schedules += items.len();
        cfg.schedules.extend(items)
    } else {
        r.warnings
            .push(format!("Skipped unsafe or unsupported Task{id}"))
    }
}
