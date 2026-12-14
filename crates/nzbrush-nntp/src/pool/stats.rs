use jiff::tz::TimeZone;
use jiff::Timestamp;
use nzbrush_core::state::ServerStatsRecord;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PeriodKeys {
    day: (i16, i8, i8),
    week: (i16, i8),
    month: (i16, i8),
}

/// Rolling local-time day / ISO-week / month byte counters for accurate provider traffic stats.
struct PeriodBytesTracker {
    keys: PeriodKeys,
    last_rollover_sec: i64,
    bytes_day: u64,
    bytes_week: u64,
    bytes_month: u64,
}

impl PeriodBytesTracker {
    fn new(now: Timestamp, day: u64, week: u64, month: u64) -> Self {
        Self {
            keys: Self::keys_for(now),
            last_rollover_sec: now.as_second(),
            bytes_day: day,
            bytes_week: week,
            bytes_month: month,
        }
    }

    fn keys_for(ts: Timestamp) -> PeriodKeys {
        let tz = nzbrush_core::schedule::local_timezone();
        Self::keys_for_in_tz(ts, &tz)
    }

    fn keys_for_in_tz(ts: Timestamp, tz: &TimeZone) -> PeriodKeys {
        let dt = tz.to_datetime(ts).date();
        let iso = dt.iso_week_date();
        PeriodKeys {
            day: (dt.year(), dt.month(), dt.day()),
            week: (iso.year(), iso.week()),
            month: (dt.year(), dt.month()),
        }
    }

    fn rollover_in_tz(&mut self, ts: Timestamp, tz: &TimeZone) {
        let cur = Self::keys_for_in_tz(ts, tz);
        if self.keys.day != cur.day {
            self.keys.day = cur.day;
            self.bytes_day = 0;
        }
        if self.keys.week != cur.week {
            self.keys.week = cur.week;
            self.bytes_week = 0;
        }
        if self.keys.month != cur.month {
            self.keys.month = cur.month;
            self.bytes_month = 0;
        }
        self.last_rollover_sec = ts.as_second();
    }

    fn rollover(&mut self, ts: Timestamp) {
        let sec = ts.as_second();
        if sec == self.last_rollover_sec {
            return;
        }
        let tz = nzbrush_core::schedule::local_timezone();
        self.rollover_in_tz(ts, &tz);
    }

    fn record(&mut self, bytes: u64, ts: Timestamp) {
        self.rollover(ts);
        self.bytes_day = self.bytes_day.saturating_add(bytes);
        self.bytes_week = self.bytes_week.saturating_add(bytes);
        self.bytes_month = self.bytes_month.saturating_add(bytes);
    }

    fn snapshot(&mut self, ts: Timestamp) -> (u64, u64, u64) {
        self.rollover(ts);
        (self.bytes_day, self.bytes_week, self.bytes_month)
    }

    /// Reset period buckets according to `scope` (`"day" | "week" | "month" | "all"`).
    /// Returns `true` if a full `"all"` reset was performed.
    fn reset(&mut self, scope: &str, now: Timestamp) -> bool {
        match scope {
            "day" => {
                self.bytes_day = 0;
                false
            }
            "week" => {
                self.bytes_day = 0;
                self.bytes_week = 0;
                false
            }
            "month" => {
                self.bytes_day = 0;
                self.bytes_week = 0;
                self.bytes_month = 0;
                false
            }
            _ => {
                *self = Self::new(now, 0, 0, 0);
                true
            }
        }
    }
}

/// Traffic counters, article tallies, and rolling throughput window for one NNTP provider.
pub(super) struct ProviderStats {
    bytes_total: AtomicU64,
    quota_baseline_bytes: AtomicU64,
    period_bytes: Mutex<PeriodBytesTracker>,
    speed_window: Mutex<VecDeque<(Instant, u64)>>,
    articles_tried: AtomicU64,
    articles_success: AtomicU64,
    articles_failed: AtomicU64,
}

impl ProviderStats {
    pub(super) fn new(initial: Option<&ServerStatsRecord>) -> Self {
        let now = Timestamp::now();
        let bytes_total = initial.map(|s| s.bytes_total).unwrap_or(0);
        let quota_baseline_bytes = initial
            .map(|s| s.quota_baseline_bytes)
            .unwrap_or(0)
            .min(bytes_total);
        Self {
            bytes_total: AtomicU64::new(bytes_total),
            quota_baseline_bytes: AtomicU64::new(quota_baseline_bytes),
            period_bytes: Mutex::new(PeriodBytesTracker::new(
                now,
                initial.map(|s| s.bytes_day).unwrap_or(0),
                initial.map(|s| s.bytes_week).unwrap_or(0),
                initial.map(|s| s.bytes_month).unwrap_or(0),
            )),
            speed_window: Mutex::new(VecDeque::new()),
            articles_tried: AtomicU64::new(initial.map(|s| s.articles_tried).unwrap_or(0)),
            articles_success: AtomicU64::new(initial.map(|s| s.articles_success).unwrap_or(0)),
            articles_failed: AtomicU64::new(initial.map(|s| s.articles_failed).unwrap_or(0)),
        }
    }

    pub(super) fn bytes_total(&self) -> u64 {
        self.bytes_total.load(Ordering::Relaxed)
    }

    pub(super) fn quota_bytes_used(&self) -> u64 {
        self.bytes_total()
            .saturating_sub(self.quota_baseline_bytes.load(Ordering::Relaxed))
    }

    pub(super) fn reset_quota_baseline(&self) {
        self.quota_baseline_bytes
            .store(self.bytes_total(), Ordering::Relaxed);
    }

    pub(super) fn record_bytes_at(&self, bytes: u64, ts: Timestamp) {
        self.bytes_total.fetch_add(bytes, Ordering::Relaxed);
        self.period_bytes.lock().record(bytes, ts);
        let now = Instant::now();
        let mut win = self.speed_window.lock();
        win.push_back((now, bytes));
        if let Some(cutoff) = now.checked_sub(Duration::from_secs(5)) {
            while win.front().is_some_and(|(t, _)| *t < cutoff) {
                win.pop_front();
            }
        }
    }

    pub(super) fn record_article_tried(&self) {
        self.articles_tried.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_article_success(&self) {
        self.articles_success.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_article_failed(&self) {
        self.articles_failed.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn current_bps(&self) -> u64 {
        let now = Instant::now();
        let mut win = self.speed_window.lock();
        if let Some(cutoff) = now.checked_sub(Duration::from_secs(5)) {
            while win.front().is_some_and(|(t, _)| *t < cutoff) {
                win.pop_front();
            }
        }
        let sum: u64 = win.iter().map(|(_, b)| *b).sum();
        sum / 5
    }

    pub(super) fn clear_speed_window(&self) {
        self.speed_window.lock().clear();
    }

    /// Reset statistics according to `scope`. Returns `true` on full (`"all"`) reset.
    pub(super) fn reset(&self, scope: &str) -> bool {
        let now = Timestamp::now();
        let is_full = self.period_bytes.lock().reset(scope, now);
        if is_full {
            self.bytes_total.store(0, Ordering::Relaxed);
            self.quota_baseline_bytes.store(0, Ordering::Relaxed);
            self.articles_tried.store(0, Ordering::Relaxed);
            self.articles_success.store(0, Ordering::Relaxed);
            self.articles_failed.store(0, Ordering::Relaxed);
        }
        is_full
    }

    pub(super) fn snapshot_at(
        &self,
        server_name: String,
        last_error: Option<String>,
        ts: Timestamp,
    ) -> ServerStatsRecord {
        let bytes = self.bytes_total.load(Ordering::Relaxed);
        let (bytes_day, bytes_week, bytes_month) = self.period_bytes.lock().snapshot(ts);
        ServerStatsRecord {
            server_name,
            bytes_total: bytes,
            bytes_day,
            bytes_week,
            bytes_month,
            articles_tried: self.articles_tried.load(Ordering::Relaxed),
            articles_success: self.articles_success.load(Ordering::Relaxed),
            articles_failed: self.articles_failed.load(Ordering::Relaxed),
            last_error,
            quota_baseline_bytes: self.quota_baseline_bytes.load(Ordering::Relaxed),
        }
    }
}

/// Rolling 5-second download speed meter for live `kbpersec` and ETA calculations.
#[derive(Default)]
pub(super) struct SpeedMeter {
    samples: VecDeque<(Instant, u64)>,
}

impl SpeedMeter {
    pub(super) fn record(&mut self, bytes: u64) {
        let now = Instant::now();
        self.samples.push_back((now, bytes));
        self.prune(now);
    }

    pub(super) fn clear(&mut self) {
        self.samples.clear();
    }

    fn prune(&mut self, now: Instant) {
        let cutoff = now.checked_sub(Duration::from_secs(5)).unwrap_or(now);
        while let Some(&(ts, _)) = self.samples.front() {
            if ts < cutoff {
                self.samples.pop_front();
            } else {
                break;
            }
        }
    }

    pub(super) fn bytes_per_sec(&mut self) -> f64 {
        let now = Instant::now();
        self.prune(now);
        if self.samples.is_empty() {
            return 0.0;
        }
        let total: u64 = self.samples.iter().map(|(_, b)| *b).sum();
        let oldest = self.samples.front().unwrap().0;
        let span = now.duration_since(oldest).as_secs_f64().clamp(0.1, 5.0);
        total as f64 / span
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_period_bytes_tracker_uses_local_timezone_date_rollover() {
        let tz_plus8 = TimeZone::fixed(jiff::tz::offset(8));
        // 2026-03-02T15:30:00Z is 2026-03-02 23:30:00+08:00 (Monday)
        let before_local_midnight: Timestamp = "2026-03-02T15:30:00Z".parse().unwrap();
        // 2026-03-02T16:30:00Z is 2026-03-03 00:30:00+08:00 (Tuesday) — same UTC day, next local day!
        let after_local_midnight: Timestamp = "2026-03-02T16:30:00Z".parse().unwrap();

        let mut tracker = PeriodBytesTracker {
            keys: PeriodBytesTracker::keys_for_in_tz(before_local_midnight, &tz_plus8),
            last_rollover_sec: before_local_midnight.as_second(),
            bytes_day: 1000,
            bytes_week: 1000,
            bytes_month: 1000,
        };
        tracker.rollover_in_tz(after_local_midnight, &tz_plus8);
        assert_eq!(
            (tracker.bytes_day, tracker.bytes_week, tracker.bytes_month),
            (0, 1000, 1000),
            "daily bucket must roll over at local midnight even when UTC date is unchanged"
        );

        let tz_minus5 = TimeZone::fixed(jiff::tz::offset(-5));
        // 2026-03-02T23:30:00Z is 2026-03-02 18:30:00-05:00
        let before_utc_midnight: Timestamp = "2026-03-02T23:30:00Z".parse().unwrap();
        // 2026-03-03T00:30:00Z is 2026-03-02 19:30:00-05:00 — next UTC day, same local day!
        let after_utc_midnight: Timestamp = "2026-03-03T00:30:00Z".parse().unwrap();

        let mut tracker_west = PeriodBytesTracker {
            keys: PeriodBytesTracker::keys_for_in_tz(before_utc_midnight, &tz_minus5),
            last_rollover_sec: before_utc_midnight.as_second(),
            bytes_day: 2048,
            bytes_week: 2048,
            bytes_month: 2048,
        };
        tracker_west.rollover_in_tz(after_utc_midnight, &tz_minus5);
        assert_eq!(
            (
                tracker_west.bytes_day,
                tracker_west.bytes_week,
                tracker_west.bytes_month
            ),
            (2048, 2048, 2048),
            "daily bucket must NOT roll over at UTC midnight when local date has not changed"
        );

        // Verify default keys_for matches nzbrush_core::schedule::local_timezone()
        let now = Timestamp::now();
        let local_tz = nzbrush_core::schedule::local_timezone();
        assert_eq!(
            PeriodBytesTracker::keys_for(now),
            PeriodBytesTracker::keys_for_in_tz(now, &local_tz)
        );
    }
}
