//! Absolute bucket tags disambiguate stale ring slots after idle time and restarts.
use jiff::{tz::TimeZone, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Volumes {
    pub since: i64,
    first: i64,
    rings: [Vec<(i64, u64)>; 3],
    days: BTreeMap<i64, [u64; 3]>,
}
pub const WINDOWS: [(i64, usize); 3] = [(1, 60), (60, 60), (3600, 24)];

pub fn local_second(ts: Timestamp, tz: &TimeZone) -> i64 {
    ts.as_second() + i64::from(tz.to_offset(ts).seconds())
}
impl Volumes {
    pub fn new(ts: Timestamp, tz: &TimeZone) -> Self {
        Self {
            since: ts.as_second(),
            first: local_second(ts, tz).div_euclid(86400),
            ..Self::default()
        }
    }
    pub fn record(&mut self, local: i64, utc: i64, bytes: u64, success: u64, failed: u64) {
        if bytes != 0 {
            for (ring, (step, len)) in self.rings.iter_mut().zip(WINDOWS) {
                // Keep elapsed slots distinct when daylight saving repeats a local hour.
                let tick = (utc + (local - utc).rem_euclid(step)).div_euclid(step);
                ring.resize(len, (0, 0));
                let slot = &mut ring[tick.rem_euclid(len as i64) as usize];
                if tick != slot.0 {
                    *slot = (tick, bytes);
                } else {
                    slot.1 = slot.1.saturating_add(bytes);
                }
            }
        }
        let day = local.div_euclid(86400);
        self.first = self.first.min(day);
        let counts = self.days.entry(day).or_default();
        for (v, n) in counts.iter_mut().zip([bytes, success, failed]) {
            *v = v.saturating_add(n);
        }
    }

    pub fn series(&self, local: i64, utc: i64) -> VolumeSeries {
        let today = local.div_euclid(86400);
        // Bound allocations even if a restored database contains a bogus epoch.
        let first = if self.since > 0 {
            self.first.clamp(today - 36525, today)
        } else {
            today
        };
        let mut series = VolumeSeries::empty(first, today);
        for ((ring, out), (step, len)) in self.rings.iter().zip(&mut series.rings).zip(WINDOWS) {
            let now = (utc + (local - utc).rem_euclid(step)).div_euclid(step);
            let current = local.div_euclid(step).rem_euclid(len as i64);
            let rotation = (current - now).rem_euclid(len as i64) as usize;
            for (&(tick, count), v) in ring.iter().zip(out.iter_mut()) {
                if (now - len as i64 + 1..=now).contains(&tick) {
                    *v = count;
                }
            }
            out.rotate_right(rotation);
        }
        for (day, counts) in self.days.range(first..=today) {
            series.days[(day - first) as usize] = *counts;
        }
        series
    }
}
pub struct VolumeSeries {
    pub first: i64,
    pub rings: [Vec<u64>; 3],
    pub days: Vec<[u64; 3]>,
}
impl VolumeSeries {
    pub fn empty(first: i64, today: i64) -> Self {
        Self {
            first,
            rings: WINDOWS.map(|(_, n)| vec![0; n]),
            days: vec![[0; 3]; (today - first + 1) as usize],
        }
    }
    pub fn add(&mut self, other: &Self) {
        for (a, b) in self
            .rings
            .iter_mut()
            .flatten()
            .zip(other.rings.iter().flatten())
        {
            *a = a.saturating_add(*b);
        }
        for (a, b) in self.days.iter_mut().rev().zip(other.days.iter().rev()) {
            for (v, n) in a.iter_mut().zip(b) {
                *v = v.saturating_add(*n);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn repeated_hour_keeps_elapsed_buckets_and_local_date() {
        let mut v = Volumes::new(Timestamp::from_second(3600).unwrap(), &TimeZone::UTC);
        v.record(3600, 3600, 10, 0, 0);
        v.record(3600, 7200, 15, 0, 0);
        let s = v.series(3600, 7200);
        assert_eq!(s.rings[0].iter().sum::<u64>(), 15);
        assert_eq!(s.rings[1].iter().sum::<u64>(), 15);
        assert_eq!(&s.rings[2][..2], &[10, 15]);
        assert_eq!(s.days, [[25, 0, 0]]);
    }

    #[test]
    fn expiry_midnight_gaps_and_aggregate() {
        let ts = Timestamp::from_second(86399).unwrap();
        let mut v = Volumes::new(ts, &TimeZone::UTC);
        v.record(86399, 86399, 1 << 34, 1, 0);
        v.record(86400, 86400, 12, 0, 1);
        let s = v.series(86400, 86400);
        assert_eq!(s.days, [[1 << 34, 1, 0], [12, 0, 1]]);
        for ring in s.rings {
            assert_eq!(ring[0], 12);
            assert_eq!(*ring.last().unwrap(), 1 << 34);
        }
        assert_eq!(v.series(86459, 86459).rings[0].iter().sum::<u64>(), 12);
        let mut s = v.series(3 * 86400, 3 * 86400);
        assert_eq!(s.rings.iter().flatten().sum::<u64>(), 0);
        let mut b = Volumes::new(Timestamp::from_second(3 * 86400).unwrap(), &TimeZone::UTC);
        b.record(3 * 86400, 3 * 86400, 9, 1, 0);
        s.add(&b.series(3 * 86400, 3 * 86400));
        assert_eq!(s.days, [[1 << 34, 1, 0], [12, 0, 1], [0; 3], [9, 1, 0]]);
    }
}
