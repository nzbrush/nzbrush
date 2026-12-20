use super::*;

pub(super) fn post_level(unpack: bool, global: &Fields) -> PostProcessLevel {
    if !unpack {
        PostProcessLevel::Repair
    } else if ini_bool(global, "unpackcleanupdisk", false) {
        PostProcessLevel::Delete
    } else {
        PostProcessLevel::Unpack
    }
}

/// Only permit references to directory options. Do not interpolate arbitrary
/// fields such as usernames/passwords, process environment, or scripts.
pub(super) fn expand(global: &Fields, raw: &str) -> Option<String> {
    let mut path = raw.to_owned();
    for _ in 0..12 {
        if path.len() > 4096 {
            return None;
        }
        let Some(start) = path.find("${") else {
            if path.starts_with('~')
                || path.ends_with('*')
                || path.split(['/', '\\']).any(|s| s == "..")
            {
                return None;
            }
            return Some(path);
        };
        let end = start + path[start..].find('}')?;
        let key = path.get(start + 2..end)?.to_ascii_lowercase();
        if !matches!(key.as_str(), "maindir" | "destdir" | "interdir" | "nzbdir") {
            return None;
        }
        let value = global
            .get(&key)
            .filter(|v| !v.is_empty() && v.len() <= 4096)?;
        path.replace_range(start..=end, value);
    }
    None
}
pub(super) fn apply(f: &Fields, cfg: &mut Config, r: &mut MigrationReport) {
    macro_rules! set {
        ($field:ident,$value:expr) => {{
            cfg.$field = $value;
            r.imported_keys.push(stringify!($field).into());
        }};
    }
    macro_rules! numeric {
        ($key:literal,$field:ident,$scale:expr) => {
            if let Some(v) = f.get($key) {
                if let Some(n) = v
                    .parse::<u64>()
                    .ok()
                    .and_then(|v| v.checked_mul($scale))
                    .and_then(|n| n.try_into().ok())
                {
                    set!($field, n);
                } else {
                    r.warnings.push(concat!("Invalid ", $key).into())
                }
            }
        };
    }
    macro_rules! flag {
        ($key:literal,$field:ident) => {
            if let Some(v) = f.get($key) {
                if let Some(b) = parse_ini_bool_checked(v) {
                    set!($field, b)
                } else {
                    r.warnings.push(concat!("Invalid ", $key).into())
                }
            }
        };
    }
    for key in ["destdir", "interdir", "nzbdir"] {
        let raw = get(f, key);
        if raw.is_empty() {
            continue;
        }
        let Some(path) = expand(f, raw)
            .filter(|p| Path::new(p).is_absolute() && Path::new(p).parent().is_some())
        else {
            r.warnings
                .push(format!("Unresolved or non-absolute {key} skipped"));
            continue;
        };
        match key {
            "destdir" => set!(complete_dir, path.into()),
            "interdir" => set!(download_dir, path.into()),
            _ => set!(watch_dir, Some(path.into())),
        }
    }
    flag!("directwrite", direct_write);
    flag!("directunpack", direct_unpack);
    flag!("parpausequeue", pause_on_repair);
    flag!("unpackpausequeue", pause_on_unpack);
    flag!("scriptpausequeue", pause_on_script);
    numeric!("diskspace", min_free_space_bytes, 1 << 20);
    numeric!("downloadrate", bandwidth_limit_bps, 1024);
    numeric!("articlecache", article_cache_limit_bytes, 1 << 20);
    numeric!("propagationdelay", propagation_delay_mins, 1);
    numeric!("parthreads", par2_threads, 1);
    numeric!("partimelimit", par2_time_limit_secs, 60);
    numeric!("urlretries", max_url_retries, 1);
    if let Some(n) = get(f, "articleretries")
        .parse::<u32>()
        .ok()
        .and_then(|n| n.checked_add(1))
    {
        set!(max_art_tries, n)
    }
    if let Ok(n) = get(f, "nzbdirinterval").parse::<u64>() {
        if n == 0 {
            set!(watch_dir, None)
        } else {
            set!(watch_dir_scan_secs, n)
        }
    }
    if let Ok(n) = get(f, "keephistory").parse::<u32>() {
        if n > 0 {
            set!(history_retention, format!("days:{n}"))
        } else {
            r.warnings
                .push("KeepHistory=0 has no equivalent; history retained".into())
        }
    }
    if let Some(b) = parse_ini_bool_checked(get(f, "dupecheck")) {
        set!(no_dupes, if b { DupAction::Ignore } else { DupAction::Off })
    }
    if let Some(b) = parse_ini_bool_checked(get(f, "unpack")) {
        set!(default_pp, post_level(b, f))
    }
    if let Some(v) = f.get("parignoreext") {
        set!(quick_check_ext_ignore, list(v))
    }
    if let Some(v) = f.get("renameignoreext") {
        set!(ext_rename_ignore, list(v))
    }
    if let Some(v) = f.get("extcleanupdisk") {
        set!(cleanup_list, list(v))
    }
    let mb = |k| {
        get(f, k)
            .parse::<u64>()
            .ok()
            .and_then(|v| v.checked_mul(1 << 20))
            .unwrap_or(0)
    };
    let monthly = mb("monthlyquota");
    let daily = mb("dailyquota");
    if monthly > 0 || daily > 0 {
        if monthly > 0 && daily > 0 {
            r.warnings
                .push("Both quotas configured; imported only MonthlyQuota".into())
        }
        let (period, size, day) = if monthly > 0 {
            let day = get(f, "quotastartday")
                .parse::<u8>()
                .ok()
                .filter(|d| (1..=31).contains(d))
                .unwrap_or(1);
            (QuotaPeriod::Month, monthly, day)
        } else {
            (QuotaPeriod::Day, daily, 1)
        };
        set!(quota_period, period);
        set!(quota_day, day.to_string());
        set!(quota_size_bytes, size);
        r.imported_keys.push("quota_size".into());
        set!(quota_resume, true);
    }
}
