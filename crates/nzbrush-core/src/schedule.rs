use crate::config::{ScheduleAction, ScheduleItem};
use jiff::tz::TimeZone;
use jiff::Timestamp;
use std::path::Path;
use std::sync::OnceLock;

/// Resolve the local system `TimeZone`.
///
/// Uses `jiff::tz::TimeZone::try_system()` when available, otherwise resolves `TZ`
/// (TZif file path, zoneinfo identifier, or POSIX TZ rule) and `/etc/localtime` directly
/// via `TimeZone::tzif` / `TimeZone::posix`, falling back to `TimeZone::UTC`.
pub fn local_timezone() -> TimeZone {
    if let Ok(tz) = TimeZone::try_system() {
        return tz;
    }

    if let Ok(tz_env) = std::env::var("TZ") {
        if let Some(tz) = resolve_tz_env(&tz_env) {
            return tz;
        }
    }

    static ETC_LOCALTIME: OnceLock<Option<TimeZone>> = OnceLock::new();
    if let Some(tz) = ETC_LOCALTIME.get_or_init(load_etc_localtime) {
        return tz.clone();
    }

    TimeZone::UTC
}

fn resolve_tz_env(raw: &str) -> Option<TimeZone> {
    let spec = raw.trim();
    if spec.is_empty() {
        return Some(TimeZone::UTC);
    }
    let spec = spec.strip_prefix(':').unwrap_or(spec);
    if spec.is_empty() {
        return load_etc_localtime().or(Some(TimeZone::UTC));
    }
    if spec.eq_ignore_ascii_case("utc") || spec.eq_ignore_ascii_case("gmt") {
        return Some(TimeZone::UTC);
    }
    if Path::new(spec).is_absolute() {
        if let Ok(bytes) = std::fs::read(spec) {
            if let Ok(tz) = TimeZone::tzif(spec, &bytes) {
                return Some(tz);
            }
        }
    }
    for root in [
        "/usr/share/zoneinfo",
        "/var/db/timezone/zoneinfo",
        "/usr/lib/zoneinfo",
    ] {
        let candidate = Path::new(root).join(spec);
        if let Ok(bytes) = std::fs::read(&candidate) {
            if let Ok(tz) = TimeZone::tzif(spec, &bytes) {
                return Some(tz);
            }
        }
    }
    TimeZone::posix(spec).ok()
}

fn load_etc_localtime() -> Option<TimeZone> {
    let path = Path::new("/etc/localtime");
    let bytes = std::fs::read(path).ok()?;
    let name = std::fs::read_link(path)
        .ok()
        .and_then(|target| {
            let s = target.to_string_lossy().into_owned();
            s.split_once("zoneinfo/").map(|(_, rest)| rest.to_string())
        })
        .unwrap_or_else(|| "local".to_string());
    TimeZone::tzif(&name, &bytes).ok()
}

/// Evaluate which schedule actions should fire at `now` (exact minute match in local system time)
/// ordered by `priority` ascending (higher priority applied last when multiple rules share a timestamp).
pub fn due_schedules_at(items: &[ScheduleItem], now: Timestamp) -> Vec<ScheduleItem> {
    due_schedules_in_tz(items, now, &local_timezone())
}

fn due_schedules_in_tz(items: &[ScheduleItem], now: Timestamp, tz: &TimeZone) -> Vec<ScheduleItem> {
    let dt = tz.to_datetime(now);
    let dow = dt.weekday().to_monday_one_offset() as u8; // 1=Mon..7=Sun
    let hour = dt.hour() as u8;
    let minute = dt.minute() as u8;

    let mut matched: Vec<ScheduleItem> = items
        .iter()
        .filter(|it| it.enabled)
        .filter(|it| it.days.is_empty() || it.days.contains(&dow))
        .filter(|it| it.hour == hour && it.minute == minute)
        .cloned()
        .collect();

    matched.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
    matched
}

/// Recompute the effective stateful schedule actions at startup by scanning backward across the past 7 days
/// in local system time (handling midnight and day-of-week wraparound cleanly).
pub fn startup_effective_actions(items: &[ScheduleItem], now: Timestamp) -> Vec<ScheduleAction> {
    startup_actions_after_pause(items, now, 0)
}

/// Keep non-queue schedules independent of the most recent user queue decision.
pub fn startup_actions_after_pause(
    items: &[ScheduleItem],
    now: Timestamp,
    changed: i64,
) -> Vec<ScheduleAction> {
    startup_effective_actions_in_tz(items, now, &local_timezone(), changed)
}

fn startup_effective_actions_in_tz(
    items: &[ScheduleItem],
    now: Timestamp,
    tz: &TimeZone,
    changed: i64,
) -> Vec<ScheduleAction> {
    let mut events: Vec<(i64, i32, ScheduleAction)> = Vec::new();
    let dt = tz.to_datetime(now);
    let now_dow = dt.weekday().to_monday_one_offset() as i64;
    let now_min = (dt.hour() as i64) * 60 + (dt.minute() as i64);
    let week_mins = 7 * 24 * 60;

    for it in items.iter().filter(|i| i.enabled) {
        if !is_stateful_action(&it.action) {
            continue;
        }
        let days: Vec<u8> = if it.days.is_empty() {
            vec![1, 2, 3, 4, 5, 6, 7]
        } else {
            it.days.clone()
        };
        for d in days {
            let item_min = (it.hour as i64) * 60 + (it.minute as i64);
            let mut delta = ((now_dow - d as i64) * 24 * 60) + (now_min - item_min);
            if delta < 0 {
                delta += week_mins;
            }
            if changed > 0
                && matches!(
                    it.action,
                    ScheduleAction::PauseDownload | ScheduleAction::ResumeDownload
                )
            {
                // Resolve the civil date in the schedule zone, even across DST.
                let days_back = (delta + item_min - now_min) / 1440;
                let mut date = dt.date();
                for _ in 0..days_back {
                    if let Ok(prev) = date.yesterday() {
                        date = prev;
                    }
                }
                if it.hour >= 24
                    || it.minute >= 60
                    || tz
                        .to_timestamp(date.at(it.hour as i8, it.minute as i8, 0, 0))
                        .is_ok_and(|event| event.as_second() <= changed)
                {
                    continue;
                }
            }
            events.push((delta, it.priority, it.action.clone()));
        }
    }

    // Oldest first so newer actions overwrite older ones; tie-break by priority ascending (higher priority applied last)
    events.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    events.into_iter().map(|(_, _, a)| a).collect()
}

fn is_stateful_action(action: &ScheduleAction) -> bool {
    matches!(
        action,
        ScheduleAction::PauseDownload
            | ScheduleAction::ResumeDownload
            | ScheduleAction::PausePostProc
            | ScheduleAction::ResumePostProc
            | ScheduleAction::SpeedLimit { .. }
            | ScheduleAction::EnableServer { .. }
            | ScheduleAction::DisableServer { .. }
            | ScheduleAction::PauseCategory { .. }
            | ScheduleAction::ResumeCategory { .. }
            | ScheduleAction::SetPriority { .. }
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::tz::Offset;

    #[test]
    fn test_due_schedules_matches_local_system_time() {
        let now = Timestamp::now();
        let tz = local_timezone();
        let local_dt = tz.to_datetime(now);
        let dow = local_dt.weekday().to_monday_one_offset() as u8;
        let hour = local_dt.hour() as u8;
        let minute = local_dt.minute() as u8;

        let items = vec![
            ScheduleItem {
                id: "local_match".into(),
                enabled: true,
                days: vec![dow],
                hour,
                minute,
                priority: 1,
                action: ScheduleAction::PauseDownload,
            },
            ScheduleItem {
                id: "wrong_minute".into(),
                enabled: true,
                days: vec![dow],
                hour,
                minute: (minute + 1) % 60,
                priority: 2,
                action: ScheduleAction::ResumeDownload,
            },
            ScheduleItem {
                id: "disabled_match".into(),
                enabled: false,
                days: vec![dow],
                hour,
                minute,
                priority: 3,
                action: ScheduleAction::PausePostProc,
            },
        ];

        let due = due_schedules_at(&items, now);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].id, "local_match");

        if Path::new("/etc/localtime").exists() {
            assert!(
                load_etc_localtime().is_some(),
                "/etc/localtime exists and must parse as valid TZif"
            );
        }
    }

    #[test]
    fn test_due_and_startup_schedules_respect_non_utc_timezone() {
        // 2026-12-03 19:33:00 UTC == 2026-12-04 03:33:00 +08:00 (Friday = 5)
        let utc_ts = Offset::UTC
            .to_timestamp(jiff::civil::date(2026, 12, 3).at(19, 33, 0, 0))
            .unwrap();
        let tz_plus8 = TimeZone::fixed(Offset::constant(8));

        let items = vec![
            ScheduleItem {
                id: "local_0333".into(),
                enabled: true,
                days: vec![5], // Friday in +08:00 (Thursday in UTC!)
                hour: 3,
                minute: 33,
                priority: 1,
                action: ScheduleAction::PauseDownload,
            },
            ScheduleItem {
                id: "utc_1933".into(),
                enabled: true,
                days: vec![4], // Thursday in UTC
                hour: 19,
                minute: 33,
                priority: 2,
                action: ScheduleAction::ResumeDownload,
            },
        ];

        let due = due_schedules_in_tz(&items, utc_ts, &tz_plus8);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].id, "local_0333");

        // Startup recomputation at 03:34 +08:00 sees 03:33 +08:00 as most recent (last action)
        let one_min_later = Offset::UTC
            .to_timestamp(jiff::civil::date(2026, 12, 3).at(19, 34, 0, 0))
            .unwrap();
        let startup = startup_effective_actions_in_tz(&items, one_min_later, &tz_plus8, 0);
        assert!(matches!(
            startup.last(),
            Some(ScheduleAction::PauseDownload)
        ));

        // Verify POSIX TZ parsing works for fixed/DST rules as well
        let posix_plus8 = resolve_tz_env("CST-8").expect("CST-8 must parse");
        assert_eq!(posix_plus8.to_offset(utc_ts).seconds(), 8 * 3600);
        let due_posix = due_schedules_in_tz(&items, utc_ts, &posix_plus8);
        assert_eq!(due_posix.len(), 1);
        assert_eq!(due_posix[0].id, "local_0333");
    }
}
