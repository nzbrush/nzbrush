use crate::config::{ScheduleAction, ScheduleItem};
use jiff::tz::Offset;
use jiff::Timestamp;

/// Evaluate which schedule actions should fire at `now` (exact minute match)
/// ordered by `priority` ascending (higher priority applied last when multiple rules share a timestamp).
pub fn due_schedules_at(items: &[ScheduleItem], now: Timestamp) -> Vec<ScheduleItem> {
    let zdt = Offset::UTC.to_datetime(now);
    let dow = zdt.weekday().to_monday_one_offset() as u8; // 1=Mon..7=Sun
    let hour = zdt.hour() as u8;
    let minute = zdt.minute() as u8;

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
/// (handling midnight and day-of-week wraparound cleanly).
pub fn startup_effective_actions(items: &[ScheduleItem], now: Timestamp) -> Vec<ScheduleAction> {
    let mut events: Vec<(i64, i32, ScheduleAction)> = Vec::new();
    let zdt = Offset::UTC.to_datetime(now);
    let now_dow = zdt.weekday().to_monday_one_offset() as i64;
    let now_min = (zdt.hour() as i64) * 60 + (zdt.minute() as i64);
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
