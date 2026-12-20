use jiff::tz::TimeZone;
use jiff::Timestamp;
use nzbrush_core::state::{
    volumes::{local_second, Volumes},
    ServerStatsRecord,
};
use parking_lot::Mutex;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::Instant;

const SPEED_RING_BUCKETS: usize = 16;
const SPEED_WINDOW_US: u64 = 5_000_000;
const BUCKET_LOCK_BIT: u64 = 1u64 << 63;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PeriodKeys {
    day: (i16, i8, i8),
    week: (i16, i8),
    month: (i16, i8),
}

/// Rolling local-time day / ISO-week / month byte counters with cached `[day_start_sec, next_rollover_sec)`
/// calendar day bounds so `local_timezone()` is only queried on local midnight crossings.
struct PeriodBytesTracker {
    keys: PeriodKeys,
    day_start_sec: i64,
    next_rollover_sec: i64,
    bytes_day: u64,
    bytes_week: u64,
    bytes_month: u64,
}

impl PeriodBytesTracker {
    fn new(now: Timestamp, day: u64, week: u64, month: u64) -> Self {
        let tz = nzbrush_core::schedule::local_timezone();
        Self::new_in_tz(now, &tz, day, week, month)
    }

    fn new_in_tz(now: Timestamp, tz: &TimeZone, day: u64, week: u64, month: u64) -> Self {
        let (day_start_sec, next_rollover_sec) = Self::day_bounds_in_tz(now, tz);
        Self {
            keys: Self::keys_for_in_tz(now, tz),
            day_start_sec,
            next_rollover_sec,
            bytes_day: day,
            bytes_week: week,
            bytes_month: month,
        }
    }

    fn day_bounds(&self) -> (i64, i64) {
        (self.day_start_sec, self.next_rollover_sec)
    }

    fn reset_scope(&mut self, scope: &str, now: Timestamp) -> Option<(i64, i64)> {
        match scope {
            "day" => {
                self.bytes_day = 0;
                None
            }
            "week" => {
                self.bytes_day = 0;
                self.bytes_week = 0;
                None
            }
            "month" => {
                self.bytes_day = 0;
                self.bytes_week = 0;
                self.bytes_month = 0;
                None
            }
            _ => {
                *self = Self::new(now, 0, 0, 0);
                Some(self.day_bounds())
            }
        }
    }

    #[cfg(test)]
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

    fn day_bounds_in_tz(ts: Timestamp, tz: &TimeZone) -> (i64, i64) {
        let dt = tz.to_datetime(ts).date();
        let cur_sec = ts.as_second();
        let start_sec = tz
            .to_ambiguous_timestamp(dt.at(0, 0, 0, 0))
            .compatible()
            .map(|t| t.as_second())
            .unwrap_or(cur_sec);
        let end_sec = dt
            .tomorrow()
            .and_then(|next_dt| {
                tz.to_ambiguous_timestamp(next_dt.at(0, 0, 0, 0))
                    .compatible()
            })
            .map(|t| t.as_second())
            .unwrap_or_else(|_| cur_sec.saturating_add(1));
        (
            start_sec.min(cur_sec),
            end_sec.max(cur_sec.saturating_add(1)),
        )
    }

    fn advance_keys_in_tz(&mut self, ts: Timestamp, tz: &TimeZone) -> (bool, bool, bool, i64, i64) {
        let cur = Self::keys_for_in_tz(ts, tz);
        let reset_day = self.keys.day != cur.day;
        if reset_day {
            self.keys.day = cur.day;
            self.bytes_day = 0;
        }
        let reset_week = self.keys.week != cur.week;
        if reset_week {
            self.keys.week = cur.week;
            self.bytes_week = 0;
        }
        let reset_month = self.keys.month != cur.month;
        if reset_month {
            self.keys.month = cur.month;
            self.bytes_month = 0;
        }
        let (start, end) = Self::day_bounds_in_tz(ts, tz);
        self.day_start_sec = start;
        self.next_rollover_sec = end;
        (reset_day, reset_week, reset_month, start, end)
    }

    #[cfg(test)]
    fn rollover_in_tz(&mut self, ts: Timestamp, tz: &TimeZone) {
        let sec = ts.as_second();
        if sec >= self.day_start_sec && sec < self.next_rollover_sec {
            return;
        }
        let _ = self.advance_keys_in_tz(ts, tz);
    }
}

struct SpeedBucket {
    tag: AtomicU64,
    bytes: AtomicU64,
    first_us: AtomicU64,
    last_us: AtomicU64,
}

impl SpeedBucket {
    const fn new() -> Self {
        Self {
            tag: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
            first_us: AtomicU64::new(0),
            last_us: AtomicU64::new(0),
        }
    }
}

/// Lock-free 5-second rolling throughput ring using 16 fixed 1-second atomic buckets and an
/// O(1) `clear_gen` invalidation epoch.
pub(super) struct LockFreeSpeedWindow {
    epoch: Instant,
    clear_gen: AtomicU64,
    buckets: [SpeedBucket; SPEED_RING_BUCKETS],
}

impl Default for LockFreeSpeedWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl LockFreeSpeedWindow {
    pub(super) fn new() -> Self {
        Self {
            epoch: Instant::now(),
            clear_gen: AtomicU64::new(1),
            buckets: [const { SpeedBucket::new() }; SPEED_RING_BUCKETS],
        }
    }

    #[inline]
    fn now_us(&self) -> u64 {
        self.epoch.elapsed().as_micros().min(u64::MAX as u128) as u64
    }

    #[inline]
    fn pack_tag(gen: u64, sec: u64) -> u64 {
        ((gen & 0x7FFF_FFFF) << 32) | (sec & 0xFFFF_FFFF)
    }

    #[inline]
    pub(super) fn record(&self, bytes: u64) {
        self.record_at_us(bytes, self.now_us());
    }

    pub(super) fn record_at_us(&self, bytes: u64, now_us: u64) {
        let gen = self.clear_gen.load(Ordering::Acquire);
        let sec = now_us / 1_000_000;
        let target_tag = Self::pack_tag(gen, sec);
        let bucket = &self.buckets[(sec as usize) & (SPEED_RING_BUCKETS - 1)];

        loop {
            let cur_tag = bucket.tag.load(Ordering::Acquire);
            if cur_tag == target_tag {
                bucket.bytes.fetch_add(bytes, Ordering::Relaxed);
                if now_us > bucket.last_us.load(Ordering::Relaxed) {
                    bucket.last_us.fetch_max(now_us, Ordering::Relaxed);
                }
                return;
            }
            if cur_tag == (target_tag | BUCKET_LOCK_BIT) {
                std::hint::spin_loop();
                continue;
            }
            let clean_cur = cur_tag & !BUCKET_LOCK_BIT;
            if clean_cur > target_tag {
                return;
            }
            if cur_tag & BUCKET_LOCK_BIT != 0 {
                std::hint::spin_loop();
                continue;
            }
            if bucket
                .tag
                .compare_exchange_weak(
                    cur_tag,
                    target_tag | BUCKET_LOCK_BIT,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                bucket.first_us.store(now_us, Ordering::Relaxed);
                bucket.last_us.store(now_us, Ordering::Relaxed);
                bucket.bytes.store(bytes, Ordering::Relaxed);
                bucket.tag.store(target_tag, Ordering::Release);
                return;
            }
        }
    }

    /// Instantaneously invalidate all prior buckets in O(1) without locking.
    #[inline]
    pub(super) fn clear(&self) {
        self.clear_gen.fetch_add(1, Ordering::AcqRel);
    }

    pub(super) fn sample_at_us(&self, now_us: u64) -> (f64, u64) {
        let gen = self.clear_gen.load(Ordering::Acquire);
        let cur_sec = now_us / 1_000_000;
        let cutoff_us = now_us.saturating_sub(SPEED_WINDOW_US);
        let min_sec = cutoff_us / 1_000_000;

        let mut window_bytes = 0.0_f64;
        let mut oldest_in_window_us: Option<u64> = None;

        for s in min_sec..=cur_sec {
            let expected_tag = Self::pack_tag(gen, s);
            let bucket = &self.buckets[(s as usize) & (SPEED_RING_BUCKETS - 1)];
            if bucket.tag.load(Ordering::Acquire) != expected_tag {
                continue;
            }
            let b_bytes = bucket.bytes.load(Ordering::Relaxed);
            let b_first = bucket.first_us.load(Ordering::Relaxed);
            let b_last = bucket.last_us.load(Ordering::Relaxed);
            if bucket.tag.load(Ordering::Acquire) != expected_tag {
                continue;
            }
            if b_bytes == 0 || b_last < cutoff_us {
                continue;
            }
            if b_first >= cutoff_us {
                window_bytes += b_bytes as f64;
                oldest_in_window_us = Some(oldest_in_window_us.map_or(b_first, |o| o.min(b_first)));
            } else {
                let sec_end_us = (s + 1).saturating_mul(1_000_000);
                let bucket_span_us = sec_end_us.saturating_sub(b_first).max(1);
                let kept_us = sec_end_us.saturating_sub(cutoff_us).min(bucket_span_us);
                let frac = kept_us as f64 / bucket_span_us as f64;
                window_bytes += (b_bytes as f64) * frac;
                oldest_in_window_us =
                    Some(oldest_in_window_us.map_or(cutoff_us, |o| o.min(cutoff_us)));
            }
        }

        let Some(oldest_us) = oldest_in_window_us else {
            return (0.0, 0);
        };
        let span_secs = (now_us.saturating_sub(oldest_us) as f64 / 1_000_000.0).clamp(0.1, 5.0);
        let adaptive_bps = window_bytes / span_secs;
        let fixed_5s_bps = (window_bytes.round() as u64) / 5;
        (adaptive_bps, fixed_5s_bps)
    }

    #[inline]
    pub(super) fn adaptive_bytes_per_sec(&self) -> f64 {
        self.sample_at_us(self.now_us()).0
    }

    #[inline]
    pub(super) fn fixed_window_bps(&self) -> u64 {
        self.sample_at_us(self.now_us()).1
    }
}

/// Traffic counters, article tallies, and lock-free rolling throughput window for one NNTP provider.
pub(super) struct ProviderStats {
    zone: TimeZone,
    volumes: Mutex<Volumes>,
    bytes_total: AtomicU64,
    quota_baseline_bytes: AtomicU64,
    bytes_day: AtomicU64,
    bytes_week: AtomicU64,
    bytes_month: AtomicU64,
    day_start_sec: AtomicI64,
    next_rollover_sec: AtomicI64,
    period_rollover: Mutex<PeriodBytesTracker>,
    speed_window: LockFreeSpeedWindow,
    articles_tried: AtomicU64,
    articles_success: AtomicU64,
    articles_failed: AtomicU64,
    articles_missing: AtomicU64,
    articles_unclassified: AtomicU64,
}

impl ProviderStats {
    pub(super) fn new(initial: Option<&ServerStatsRecord>) -> Self {
        let now = Timestamp::now();
        let bytes_total = initial.map(|s| s.bytes_total).unwrap_or(0);
        let quota_baseline_bytes = initial
            .map(|s| s.quota_baseline_bytes)
            .unwrap_or(0)
            .min(bytes_total);
        let init_day = initial.map(|s| s.bytes_day).unwrap_or(0);
        let init_week = initial.map(|s| s.bytes_week).unwrap_or(0);
        let init_month = initial.map(|s| s.bytes_month).unwrap_or(0);
        let tracker = PeriodBytesTracker::new(now, init_day, init_week, init_month);
        let (day_start_sec, next_rollover_sec) = tracker.day_bounds();
        let zone = nzbrush_core::schedule::local_timezone();
        let volumes = initial
            .filter(|s| s.volumes.since > 0)
            .map(|s| s.volumes.clone())
            .unwrap_or_else(|| Volumes::new(now, &zone));
        Self {
            zone,
            volumes: Mutex::new(volumes),
            bytes_total: AtomicU64::new(bytes_total),
            quota_baseline_bytes: AtomicU64::new(quota_baseline_bytes),
            bytes_day: AtomicU64::new(init_day),
            bytes_week: AtomicU64::new(init_week),
            bytes_month: AtomicU64::new(init_month),
            day_start_sec: AtomicI64::new(day_start_sec),
            next_rollover_sec: AtomicI64::new(next_rollover_sec),
            period_rollover: Mutex::new(tracker),
            speed_window: LockFreeSpeedWindow::new(),
            articles_tried: AtomicU64::new(initial.map(|s| s.articles_tried).unwrap_or(0)),
            articles_success: AtomicU64::new(initial.map(|s| s.articles_success).unwrap_or(0)),
            articles_failed: AtomicU64::new(initial.map(|s| s.articles_failed).unwrap_or(0)),
            articles_missing: AtomicU64::new(initial.map(|s| s.articles_missing).unwrap_or(0)),
            articles_unclassified: AtomicU64::new(
                initial.map(|s| s.articles_unclassified).unwrap_or(0),
            ),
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

    fn ensure_period_current(&self, ts: Timestamp) {
        let sec = ts.as_second();
        if sec >= self.day_start_sec.load(Ordering::Acquire)
            && sec < self.next_rollover_sec.load(Ordering::Acquire)
        {
            return;
        }
        let mut tracker = self.period_rollover.lock();
        if sec >= self.day_start_sec.load(Ordering::Relaxed)
            && sec < self.next_rollover_sec.load(Ordering::Relaxed)
        {
            return;
        }
        self.next_rollover_sec.store(i64::MIN, Ordering::Release);
        let tz = nzbrush_core::schedule::local_timezone();
        let (reset_day, reset_week, reset_month, new_start, new_end) =
            tracker.advance_keys_in_tz(ts, &tz);
        if reset_day {
            self.bytes_day.store(0, Ordering::Relaxed);
        }
        if reset_week {
            self.bytes_week.store(0, Ordering::Relaxed);
        }
        if reset_month {
            self.bytes_month.store(0, Ordering::Relaxed);
        }
        self.day_start_sec.store(new_start, Ordering::Release);
        self.next_rollover_sec.store(new_end, Ordering::Release);
    }

    pub(super) fn record_bytes_at(&self, bytes: u64, ts: Timestamp) {
        let mut volumes = self.volumes.lock();
        volumes.record(local_second(ts, &self.zone), ts.as_second(), bytes, 0, 0);
        self.bytes_total.fetch_add(bytes, Ordering::Relaxed);
        // Release before taking period_rollover (reset takes period_rollover first).
        drop(volumes);
        self.speed_window.record(bytes);
        let sec = ts.as_second();
        let start = self.day_start_sec.load(Ordering::Acquire);
        let end = self.next_rollover_sec.load(Ordering::Acquire);
        if sec >= start && sec < end {
            self.bytes_day.fetch_add(bytes, Ordering::Relaxed);
            self.bytes_week.fetch_add(bytes, Ordering::Relaxed);
            self.bytes_month.fetch_add(bytes, Ordering::Relaxed);
            return;
        }
        let mut tracker = self.period_rollover.lock();
        if sec < self.day_start_sec.load(Ordering::Relaxed)
            || sec >= self.next_rollover_sec.load(Ordering::Relaxed)
        {
            self.next_rollover_sec.store(i64::MIN, Ordering::Release);
            let tz = nzbrush_core::schedule::local_timezone();
            let (reset_day, reset_week, reset_month, new_start, new_end) =
                tracker.advance_keys_in_tz(ts, &tz);
            if reset_day {
                self.bytes_day.store(0, Ordering::Relaxed);
            }
            if reset_week {
                self.bytes_week.store(0, Ordering::Relaxed);
            }
            if reset_month {
                self.bytes_month.store(0, Ordering::Relaxed);
            }
            self.day_start_sec.store(new_start, Ordering::Release);
            self.next_rollover_sec.store(new_end, Ordering::Release);
        }
        self.bytes_day.fetch_add(bytes, Ordering::Relaxed);
        self.bytes_week.fetch_add(bytes, Ordering::Relaxed);
        self.bytes_month.fetch_add(bytes, Ordering::Relaxed);
    }

    pub(super) fn record_article_tried(&self) {
        self.articles_tried.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_article_success(&self) {
        let mut volumes = self.volumes.lock();
        let ts = Timestamp::now();
        volumes.record(local_second(ts, &self.zone), ts.as_second(), 0, 1, 0);
        self.articles_success.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_article_failed(&self) {
        let mut volumes = self.volumes.lock();
        let ts = Timestamp::now();
        volumes.record(local_second(ts, &self.zone), ts.as_second(), 0, 0, 1);
        self.articles_failed.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_article_missing(&self) {
        let mut volumes = self.volumes.lock();
        let ts = Timestamp::now();
        volumes.record(local_second(ts, &self.zone), ts.as_second(), 0, 0, 1);
        self.articles_failed.fetch_add(1, Ordering::Relaxed);
        self.articles_missing.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn current_bps(&self) -> u64 {
        self.speed_window.fixed_window_bps()
    }

    pub(super) fn clear_speed_window(&self) {
        self.speed_window.clear();
    }

    /// Reset statistics according to `scope`. Returns `true` on full (`"all"`) reset.
    pub(super) fn reset(&self, scope: &str) -> bool {
        let now = Timestamp::now();
        let mut tracker = self.period_rollover.lock();
        if !matches!(scope, "day" | "week" | "month") {
            self.next_rollover_sec.store(i64::MIN, Ordering::Release);
        }
        let full_bounds = tracker.reset_scope(scope, now);
        match scope {
            "day" => {
                self.bytes_day.store(0, Ordering::Relaxed);
                false
            }
            "week" => {
                self.bytes_day.store(0, Ordering::Relaxed);
                self.bytes_week.store(0, Ordering::Relaxed);
                false
            }
            "month" => {
                self.bytes_day.store(0, Ordering::Relaxed);
                self.bytes_week.store(0, Ordering::Relaxed);
                self.bytes_month.store(0, Ordering::Relaxed);
                false
            }
            _ => {
                let (new_start, new_end) = full_bounds.unwrap();
                self.bytes_day.store(0, Ordering::Relaxed);
                self.bytes_week.store(0, Ordering::Relaxed);
                self.bytes_month.store(0, Ordering::Relaxed);
                let mut volumes = self.volumes.lock();
                *volumes = Volumes::new(now, &self.zone);
                self.bytes_total.store(0, Ordering::Relaxed);
                self.quota_baseline_bytes.store(0, Ordering::Relaxed);
                self.articles_tried.store(0, Ordering::Relaxed);
                self.articles_success.store(0, Ordering::Relaxed);
                self.articles_failed.store(0, Ordering::Relaxed);
                self.articles_missing.store(0, Ordering::Relaxed);
                self.articles_unclassified.store(0, Ordering::Relaxed);
                self.day_start_sec.store(new_start, Ordering::Release);
                self.next_rollover_sec.store(new_end, Ordering::Release);
                true
            }
        }
    }

    pub(super) fn snapshot_at(
        &self,
        server_name: String,
        last_error: Option<String>,
        ts: Timestamp,
    ) -> ServerStatsRecord {
        self.ensure_period_current(ts);
        let volumes = self.volumes.lock();
        let bytes = self.bytes_total.load(Ordering::Relaxed);
        ServerStatsRecord {
            volumes: volumes.clone(),
            server_name,
            bytes_total: bytes,
            bytes_day: self.bytes_day.load(Ordering::Relaxed),
            bytes_week: self.bytes_week.load(Ordering::Relaxed),
            bytes_month: self.bytes_month.load(Ordering::Relaxed),
            articles_tried: self.articles_tried.load(Ordering::Relaxed),
            articles_success: self.articles_success.load(Ordering::Relaxed),
            articles_failed: self.articles_failed.load(Ordering::Relaxed),
            articles_missing: self.articles_missing.load(Ordering::Relaxed),
            articles_unclassified: self.articles_unclassified.load(Ordering::Relaxed),
            last_error,
            quota_baseline_bytes: self.quota_baseline_bytes.load(Ordering::Relaxed),
        }
    }
}

/// Lock-free rolling 5-second download speed meter for live `kbpersec` and ETA calculations.
#[derive(Default)]
pub(super) struct SpeedMeter {
    ring: LockFreeSpeedWindow,
}

impl SpeedMeter {
    #[inline]
    pub(super) fn record(&self, bytes: u64) {
        self.ring.record(bytes);
    }

    #[inline]
    pub(super) fn clear(&self) {
        self.ring.clear();
    }

    #[inline]
    pub(super) fn bytes_per_sec(&self) -> f64 {
        self.ring.adaptive_bytes_per_sec()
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

        let mut tracker =
            PeriodBytesTracker::new_in_tz(before_local_midnight, &tz_plus8, 1000, 1000, 1000);
        assert!(before_local_midnight.as_second() >= tracker.day_start_sec);
        assert!(before_local_midnight.as_second() < tracker.next_rollover_sec);
        assert!(after_local_midnight.as_second() >= tracker.next_rollover_sec);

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

        let mut tracker_west =
            PeriodBytesTracker::new_in_tz(before_utc_midnight, &tz_minus5, 2048, 2048, 2048);
        assert!(
            after_utc_midnight.as_second() < tracker_west.next_rollover_sec,
            "cached next_rollover_sec must span across UTC midnight until local midnight"
        );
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

    #[test]
    fn test_lock_free_speed_window_subsecond_steady_wrap_and_intra_second_clear() {
        let win = LockFreeSpeedWindow::new();
        assert_eq!(win.sample_at_us(0), (0.0, 0));

        // 1. Sub-second ramp: 500 KB at t=100ms and 500 KB at t=600ms (0.5s span -> 2 MB/s adaptive).
        win.record_at_us(500_000, 100_000);
        assert_eq!(
            win.sample_at_us(120_000),
            (5_000_000.0, 100_000),
            "0.02s span must clamp to 0.1s minimum"
        );
        win.record_at_us(500_000, 600_000);
        let (adapt_half_sec, fixed_half_sec) = win.sample_at_us(600_000);
        assert!((adapt_half_sec - 2_000_000.0).abs() < 1.0);
        assert_eq!(fixed_half_sec, 200_000);

        // 2. Intra-second `clear()` at t=650ms must instantaneously zero the window AND allow
        //    fresh samples at t=700ms..950ms (within the exact same second `sec=0`) without
        //    contamination from pre-clear bytes.
        win.clear();
        assert_eq!(win.sample_at_us(650_000), (0.0, 0));
        win.record_at_us(250_000, 700_000);
        win.record_at_us(250_000, 950_000);
        let (post_clear_adapt, post_clear_fixed) = win.sample_at_us(950_000);
        assert!(
            (post_clear_adapt - 2_000_000.0).abs() < 1.0,
            "expected 500 KB / 0.25s = 2 MB/s after intra-second clear, got {post_clear_adapt}"
        );
        assert_eq!(post_clear_fixed, 100_000);

        // 3. Steady 10 MB/s stream across 22 seconds (wrapping 16-bucket ring cleanly).
        win.clear();
        for step in 10..=220u64 {
            // 1 MB every 100 ms = 10 MB/s from t=1.0s to t=22.0s
            win.record_at_us(1_000_000, step * 100_000);
        }
        let (steady_adapt, steady_fixed) = win.sample_at_us(22_050_000);
        assert!(
            (steady_adapt - 10_000_000.0).abs() < 400_000.0,
            "expected ~10 MB/s steady throughput across 16-bucket wraparound, got {steady_adapt}"
        );
        assert!(
            (9_600_000..=10_400_000).contains(&steady_fixed),
            "expected ~10 MB/s fixed 5s window throughput, got {steady_fixed}"
        );

        // 4. Exact >5.0s idle expiration returns (0.0, 0).
        assert_eq!(win.sample_at_us(27_051_000), (0.0, 0));
    }

    #[test]
    fn test_concurrent_speed_meter_and_provider_stats_clear_zeroes_instantly() {
        use crate::pool::ProviderPool;
        use nzbrush_core::config::{ProxyConfig, ServerConfig};
        use std::sync::{Arc, Barrier};

        let srv = ServerConfig {
            name: "conc_srv".to_string(),
            host: "127.0.0.1".to_string(),
            port: 119,
            enabled: true,
            ..Default::default()
        };
        let pool = Arc::new(ProviderPool::new(
            vec![srv],
            ProxyConfig::default(),
            4,
            2,
            0,
            &[],
        ));
        let threads = 8usize;
        let iters_per_thread = 500usize;
        let chunk = 4_096u64;
        let barrier = Arc::new(Barrier::new(threads));

        // Wave 1: 8 concurrent threads hammer `record_server_bytes_at` + global `speed_meter`.
        let mut handles = Vec::with_capacity(threads);
        for _ in 0..threads {
            let p = Arc::clone(&pool);
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b.wait();
                let ts = Timestamp::now();
                for _ in 0..iters_per_thread {
                    p.record_server_bytes_at("conc_srv", chunk, ts);
                    p.speed_meter.record(chunk);
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }

        let expected_wave1 = (threads * iters_per_thread) as u64 * chunk;
        assert!(pool.current_bytes_per_sec() > 0.0);
        assert!(pool.server_runtime_metrics()["conc_srv"].2 > 0);
        let st1 = &pool.all_stats()[0];
        assert_eq!(st1.bytes_total, expected_wave1);
        assert_eq!(st1.bytes_day, expected_wave1);
        assert_eq!(st1.bytes_week, expected_wave1);
        assert_eq!(st1.bytes_month, expected_wave1);

        // `clear_speed_meter()` must instantaneously zero both global and per-provider live speed
        // windows in O(1) while preserving cumulative & period stats.
        pool.clear_speed_meter();
        assert_eq!(pool.current_bytes_per_sec(), 0.0);
        assert_eq!(pool.server_runtime_metrics()["conc_srv"].2, 0);
        assert_eq!(pool.all_stats()[0].bytes_total, expected_wave1);

        // Wave 2: Immediate concurrent writes in the same second after `clear_speed_meter()`.
        let barrier2 = Arc::new(Barrier::new(threads));
        let mut handles2 = Vec::with_capacity(threads);
        for _ in 0..threads {
            let p = Arc::clone(&pool);
            let b = Arc::clone(&barrier2);
            handles2.push(std::thread::spawn(move || {
                b.wait();
                let ts = Timestamp::now();
                for _ in 0..iters_per_thread {
                    p.record_server_bytes_at("conc_srv", chunk, ts);
                    p.speed_meter.record(chunk);
                }
            }));
        }
        for h in handles2 {
            h.join().unwrap();
        }
        assert!(pool.current_bytes_per_sec() > 0.0);
        assert!(pool.server_runtime_metrics()["conc_srv"].2 > 0);
        assert_eq!(pool.all_stats()[0].bytes_total, expected_wave1 * 2);
        assert_eq!(pool.all_stats()[0].bytes_day, expected_wave1 * 2);
    }

    #[test]
    fn test_provider_stats_missing_vs_transport_error_round_trip_and_reset() {
        let initial = ServerStatsRecord {
            server_name: "primary".to_string(),
            bytes_total: 10_000,
            bytes_day: 2_000,
            bytes_week: 5_000,
            bytes_month: 10_000,
            articles_tried: 10,
            articles_success: 6,
            articles_failed: 4,
            articles_missing: 2,
            articles_unclassified: 1,
            last_error: None,
            quota_baseline_bytes: 0,
            volumes: Default::default(),
        };
        let stats = ProviderStats::new(Some(&initial));
        let ts = Timestamp::now();

        // 1 success, 2 missing (430), 1 non-430 protocol/transport/decode error
        stats.record_article_tried();
        stats.record_article_success();
        stats.record_bytes_at(1_024, ts);

        stats.record_article_tried();
        stats.record_article_missing();

        stats.record_article_tried();
        stats.record_article_missing();

        stats.record_article_tried();
        stats.record_article_failed();

        let snap = stats.snapshot_at("primary".to_string(), None, ts);
        let at = local_second(Timestamp::now(), &stats.zone);
        assert_eq!(
            snap.volumes
                .series(at, ts.as_second())
                .days
                .iter()
                .map(|d| d[1])
                .sum::<u64>(),
            1
        );
        assert_eq!(
            snap.volumes
                .series(at, ts.as_second())
                .days
                .iter()
                .map(|d| d[2])
                .sum::<u64>(),
            3
        );
        assert_eq!(snap.articles_tried, 14);
        assert_eq!(snap.articles_success, 7);
        assert_eq!(snap.articles_failed, 7);
        assert_eq!(snap.articles_missing, 4);
        assert_eq!(snap.articles_unclassified, 1);
        assert_eq!(
            snap.articles_failed
                .saturating_sub(snap.articles_missing)
                .saturating_sub(snap.articles_unclassified),
            2
        );

        // Re-hydrate from persisted record
        let rehydrated = ProviderStats::new(Some(&snap));
        let snap2 = rehydrated.snapshot_at("primary".to_string(), None, ts);
        assert_eq!(snap2.articles_tried, 14);
        assert_eq!(snap2.articles_success, 7);
        assert_eq!(snap2.articles_failed, 7);
        assert_eq!(snap2.articles_missing, 4);
        assert_eq!(snap2.articles_unclassified, 1);

        // Period resets preserve cumulative article counters including legacy unclassified
        assert!(!rehydrated.reset("day"));
        assert!(!rehydrated.reset("week"));
        assert!(!rehydrated.reset("month"));
        let after_period = rehydrated.snapshot_at("primary".to_string(), None, ts);
        assert_eq!(
            after_period
                .volumes
                .series(local_second(ts, &rehydrated.zone), ts.as_second())
                .rings[0]
                .iter()
                .sum::<u64>(),
            1024
        );
        assert_eq!(after_period.articles_missing, 4);
        assert_eq!(after_period.articles_unclassified, 1);
        assert_eq!(after_period.articles_failed, 7);

        // Full reset ("all" / "total") clears articles_missing & articles_unclassified alongside articles_failed
        assert!(rehydrated.reset("all"));
        let after_all = rehydrated.snapshot_at("primary".to_string(), None, ts);
        assert_eq!(after_all.articles_tried, 0);
        assert_eq!(after_all.articles_success, 0);
        assert_eq!(after_all.articles_failed, 0);
        assert_eq!(
            after_all
                .volumes
                .series(local_second(ts, &rehydrated.zone), ts.as_second())
                .rings[0]
                .iter()
                .sum::<u64>(),
            0
        );
        assert_eq!(after_all.articles_missing, 0);
        assert_eq!(after_all.articles_unclassified, 0);

        let total_rehydrated = ProviderStats::new(Some(&initial));
        total_rehydrated.record_article_tried();
        total_rehydrated.record_article_missing();
        assert!(total_rehydrated.reset("total"));
        let after_total = total_rehydrated.snapshot_at("primary".to_string(), None, ts);
        assert_eq!(after_total.articles_failed, 0);
        assert_eq!(after_total.articles_missing, 0);
        assert_eq!(after_total.articles_unclassified, 0);
    }
}
