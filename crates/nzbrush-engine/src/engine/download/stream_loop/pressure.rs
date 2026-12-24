use std::time::Duration;

/// Limit initial prefetch, then make room for slow BODY replies if the window
/// is blocking dispatch and the global limiter is running short of data.
/// Only adjust the request window, never the actual token rate.
#[derive(Default)]
pub(super) struct RateWindow {
    rate: u64,
    seconds: u64,
    since: Duration,
    bytes: u64,
    blocked: bool,
}

impl RateWindow {
    pub(super) fn ceiling(
        &mut self,
        hard: usize,
        rate: u64,
        now: Duration,
        global_bytes: u64,
        wire_blocked: bool,
    ) -> usize {
        if rate != self.rate {
            *self = Self {
                rate,
                seconds: 2,
                since: now,
                bytes: global_bytes,
                blocked: false,
            };
        }
        if rate == 0 {
            return hard;
        }
        self.blocked |= wire_blocked;
        let elapsed = now.saturating_sub(self.since);
        if elapsed >= Duration::from_secs(3) {
            let delivered = global_bytes.saturating_sub(self.bytes);
            if self.blocked && (delivered as f64) < rate as f64 * elapsed.as_secs_f64() * 0.97 {
                // Keep a productive window for the rest of this rate setting.
                // Shrinking as soon as throughput recovers recreates the gap.
                self.seconds = (self.seconds * 2).min(8);
            }
            self.since = now;
            self.bytes = global_bytes;
            self.blocked = false;
        }
        hard.min(usize::try_from(rate.saturating_mul(self.seconds)).unwrap_or(usize::MAX))
    }
}

#[test]
fn wire_window_tracks_live_rate_without_raising_the_hard_ceiling() {
    let hard = 128 << 20;
    let mut window = RateWindow::default();
    let mut sample = |s, rate, bytes, blocked| {
        window.ceiling(hard, rate, Duration::from_secs(s), bytes, blocked)
    };
    let mib = 1 << 20;
    assert_eq!(sample(0, mib, 0, true), 2 << 20);
    assert_eq!(sample(3, mib, 2 * mib, true), 4 << 20);
    assert_eq!(sample(6, mib, 5 * mib, true), 4 << 20);
    assert_eq!(sample(9, mib, 6 * mib, false), 4 << 20);
    assert_eq!(sample(12, mib, 8 * mib, true), 8 << 20);
    assert_eq!(sample(15, mib, 9 * mib, true), 8 << 20);
    assert_eq!(sample(16, 1, 10 * mib, true), 2);
    assert_eq!(sample(17, u64::MAX, 10 * mib, false), hard);
    assert_eq!(sample(18, 0, 10 * mib, false), hard);
    assert_eq!(sample(19, mib, 10 * mib, false), 2 << 20);
}

/// Stream-local feedback. Never recalls submitted work or changes the hard
/// reservation limit. The soft budget controls assembler spilling only.
pub(super) struct Pressure {
    last: Duration,
    ceiling: usize,
    floor: usize,
    limit: usize,
    refill: usize,
    consecutive: u8,
    last_bytes: u64,
    last_wait_us: u64,
    soft: usize,
    min_limit: usize,
    min_refill: usize,
    min_spill: usize,
}
impl Pressure {
    pub(super) fn new(now: Duration, ceiling: usize, connections: usize, capacity: usize) -> Self {
        let ceiling = ceiling.max(1);
        Self {
            last: now,
            ceiling,
            floor: connections.saturating_mul(2).clamp(1, ceiling),
            limit: ceiling,
            refill: 100,
            consecutive: 0,
            last_bytes: 0,
            last_wait_us: 0,
            soft: capacity,
            min_limit: ceiling,
            min_refill: 100,
            min_spill: capacity / 4 * 3,
        }
    }
    pub(super) fn next_due(&self) -> Duration {
        self.last.saturating_add(Duration::from_millis(100))
    }
    pub(super) fn sample(
        &mut self,
        now: Duration,
        queued: usize,
        resident: usize,
        capacity: usize,
        bytes: u64,
        wait: (u64, bool),
    ) {
        let elapsed = now.saturating_sub(self.last).as_millis().max(1);
        let arrived = bytes.saturating_sub(self.last_bytes);
        let (wait_us, active_waiter) = wait;
        // Ignore transient acquisition races. Outstanding waiters are visible
        // before their cumulative connection time is settled on drop.
        let blocked = active_waiter || wait_us.saturating_sub(self.last_wait_us) >= 2000;
        self.last = now;
        self.last_bytes = bytes;
        self.last_wait_us = wait_us;
        let used = queued.max(resident).saturating_mul(100) / capacity.max(1);
        let desired = match used {
            90.. => 15,
            75.. => 50,
            50.. if queued >= capacity / 2 || blocked => 75,
            _ if blocked => 75,
            _ => 100,
        };
        let drained = queued == 0 && used < 25 && !blocked;
        self.refill = if drained {
            (self.refill + 30).min(100)
        } else if desired < self.refill {
            self.refill.saturating_sub(25).max(desired)
        } else {
            (self.refill + 10).min(desired)
        };
        self.min_refill = self.min_refill.min(self.refill);
        if desired < 100 {
            self.consecutive = self.consecutive.saturating_add(1);
            if self.consecutive >= 3 {
                let target = (self.ceiling.saturating_mul(desired) / 100).max(self.floor);
                if self.limit > target {
                    self.limit = (self.limit - self.limit.div_ceil(4)).max(target);
                } else {
                    self.limit = self
                        .limit
                        .saturating_add(self.ceiling.div_ceil(16))
                        .min(target);
                }
            }
        } else {
            self.consecutive = 0;
            self.limit = self
                .limit
                .saturating_add(self.ceiling.div_ceil(if drained { 3 } else { 16 }))
                .min(self.ceiling);
        }
        self.min_limit = self.min_limit.min(self.limit);
        // Reserve up to half the cache for the next 50 ms of payloads after
        // permit stalls. Restore the normal 75% spill watermark gradually.
        let headroom = (u128::from(arrived) * 50 / elapsed).min((capacity / 2) as u128) as usize;
        if blocked {
            // Keep 37.5–50% headroom even when a blocked reader delivers zero bytes.
            let target = capacity
                .saturating_sub(headroom.max(capacity / 8 * 3))
                .saturating_mul(4)
                / 3;
            self.soft = self.soft.min(target);
        } else {
            self.soft = self.soft.saturating_add(capacity / 16).min(capacity);
        }
        self.min_spill = self.min_spill.min(self.soft / 4 * 3);
    }
    pub(super) fn limit(&self) -> usize {
        self.limit
    }
    pub(super) fn refill_percent(&self) -> usize {
        self.refill
    }
    pub(super) fn min_limit(&self) -> usize {
        self.min_limit
    }
    pub(super) fn min_refill(&self) -> usize {
        self.min_refill
    }
    pub(super) fn min_spill_threshold(&self) -> usize {
        self.min_spill
    }
    pub(super) fn spill_budget(&self, hard: usize) -> usize {
        self.soft.min(hard)
    }
}

#[test]
fn pressure_requires_sustained_load_and_recovers_gradually() {
    let now = Duration::ZERO;
    let cap = 64 << 20;
    for ceiling in [1, 2, 32, 512] {
        let mut p = Pressure::new(now, ceiling, 32, cap);
        for i in 1..=12 {
            p.sample(
                now + Duration::from_millis(i * 100),
                cap,
                cap,
                cap,
                i * cap as u64,
                (i * 2_000, false),
            );
            assert!((1..=ceiling).contains(&p.limit()));
            if i < 3 {
                assert_eq!(p.limit(), ceiling);
            }
            if i == 1 {
                assert_eq!(p.refill_percent(), 75);
            }
        }
        assert_eq!(p.limit(), ceiling.min(64.max(ceiling * 15 / 100)));
        assert!(p.spill_budget(cap) < cap);
        // Refill and wire recover in three samples. The spill budget
        // recovers more cautiously from 2/3 capacity at 1/16 per sample.
        for i in 13..=18 {
            p.sample(
                now + Duration::from_millis(i * 100),
                0,
                0,
                cap,
                12 * cap as u64,
                (12 * 2_000, false),
            );
            if i == 15 {
                assert_eq!((p.refill_percent(), p.limit()), (100, ceiling));
                assert!(p.spill_budget(cap) < cap);
            }
            if i == 13 {
                assert_eq!(p.refill_percent(), 45);
            }
        }
        assert_eq!(
            (p.refill_percent(), p.limit(), p.spill_budget(cap)),
            (100, ceiling, cap)
        );
    }
}

#[test]
fn a_long_wait_without_arrivals_cannot_raise_the_spill_watermark() {
    let cap = 64 << 20;
    let mut p = Pressure::new(Duration::ZERO, 512, 32, cap);
    for (i, bytes) in [10, 80, 80, 80].into_iter().enumerate() {
        let prev = p.spill_budget(cap);
        p.sample(
            Duration::from_millis(100 * (i as u64 + 1)),
            0,
            cap,
            cap,
            bytes << 20,
            (1, true),
        );
        assert!(p.spill_budget(cap) <= prev);
        assert!(p.spill_budget(cap) < cap);
    }
    assert!(p.limit() < 512);
}

#[test]
fn next_deadline_tracks_off_phase_network_events() {
    let mut p = Pressure::new(Duration::ZERO, 512, 32, 64 << 20);
    for us in [100_300, 200_300, 300_300] {
        let at = Duration::from_micros(us);
        assert!(at >= p.next_due());
        p.sample(at, 0, 64 << 20, 64 << 20, 0, (1, true));
        assert_eq!(p.next_due(), at + Duration::from_millis(100));
    }
    assert!(p.limit() < 512);
}

#[test]
fn isolated_short_permit_wait_does_not_throttle() {
    let mut p = Pressure::new(Duration::ZERO, 512, 32, 64 << 20);
    for i in 1..=4 {
        p.sample(
            Duration::from_millis(i * 100),
            0,
            1 << 20,
            64 << 20,
            0,
            (i * 200, false),
        );
    }
    assert_eq!((p.limit(), p.refill_percent()), (512, 100));
}
