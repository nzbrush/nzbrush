//! Perturb-and-observe controller for busy adaptive providers. A probe must
//! retain useful aggregate throughput before it can lower the steady cap.
use std::time::{Duration, Instant};

pub(super) struct Window {
    ceiling: usize,
    cap: usize,
    since: Option<Instant>,
    last: Option<Instant>,
    bytes: u64,
    busy_bytes: u64,
    baseline: f64,
    windows: u8,
    probe: Option<(usize, f64)>,
    cooldown: u8,
}
impl Window {
    pub(super) fn new(ceiling: usize) -> Self {
        Self {
            ceiling,
            cap: ceiling,
            since: None,
            last: None,
            bytes: 0,
            busy_bytes: 0,
            baseline: 0.,
            windows: 0,
            probe: None,
            cooldown: 0,
        }
    }
    pub(super) fn reset(&mut self) -> usize {
        *self = Self::new(self.ceiling);
        self.ceiling
    }
    pub(super) fn sample(
        &mut self,
        now: Instant,
        bytes: u64,
        busy: bool,
        enabled: bool,
    ) -> Option<usize> {
        if self.ceiling < 8 {
            return None;
        }
        let old = self.cap;
        if !enabled
            || self
                .last
                .is_some_and(|t| now.saturating_duration_since(t) >= Duration::from_secs(5))
        {
            *self = Self::new(self.ceiling);
            return (old != self.cap).then_some(self.cap);
        }
        if busy {
            self.busy_bytes = self.busy_bytes.saturating_add(bytes);
        }
        self.last = Some(now);
        let elapsed = now.saturating_duration_since(*self.since.get_or_insert(now));
        self.bytes = self.bytes.saturating_add(bytes);
        if elapsed < Duration::from_secs(3) {
            return None;
        }
        let rate = self.bytes as f64 / elapsed.as_secs_f64();
        self.since = Some(now);
        if self.busy_bytes < self.bytes - self.bytes / 5 || self.bytes == 0 {
            *self = Self::new(self.ceiling);
            return (old != self.cap).then_some(self.cap);
        }
        self.busy_bytes = 0;
        self.bytes = 0;
        self.observe(rate);
        (old != self.cap).then_some(self.cap)
    }
    fn observe(&mut self, rate: f64) {
        if let Some((prior, base)) = self.probe.take() {
            if rate < base * 0.97 {
                self.cap = prior;
                self.cooldown = 10;
            } else {
                self.cooldown = 3;
            }
            self.baseline = rate.max(base);
            self.windows = 0;
            return;
        }
        if self.cap < self.ceiling && rate < self.baseline * 0.88 {
            self.cap = self.ceiling;
            self.cooldown = 4;
            self.windows = 0;
        } else if self.cooldown > 0 {
            self.cooldown -= 1;
            self.windows = 0;
        } else if self.baseline > 0. && (rate / self.baseline - 1.).abs() < 0.05 {
            self.windows = self.windows.saturating_add(1);
            let floor = self.ceiling - self.ceiling / 4;
            if self.windows >= 3 && self.cap > floor {
                self.probe = Some((self.cap, rate));
                self.cap = self.cap.saturating_sub(self.ceiling / 8).max(floor);
            }
        } else {
            self.windows = 0;
        }
        self.baseline = rate;
    }
}

#[test]
fn probe_reverts_on_loss_and_respects_limits() {
    let mut w = Window::new(32);
    for _ in 0..4 {
        w.observe(100.);
    }
    assert_eq!(w.cap, 28);
    w.observe(92.);
    assert_eq!(w.cap, 32);
    for _ in 0..26 {
        w.observe(100.);
        assert!((24..=32).contains(&w.cap));
    }
    for _ in 0..100 {
        w.observe(100.);
        assert_eq!(w.cap, 24);
    }
    assert_eq!(w.reset(), 32);
    assert_eq!(w.cap, 32);
    let mut w = Window::new(8);
    for _ in 0..5 {
        w.observe(100.);
    }
    assert_eq!(w.cap, 7);
    assert_eq!(w.sample(Instant::now(), 1, false, false), Some(8));
    assert_eq!(Window::new(4).sample(Instant::now(), 1, true, true), None);
}

#[test]
fn idle_or_starved_provider_does_not_probe() {
    let t = Instant::now();
    let mut w = Window::new(16);
    for i in 0..24 {
        assert_eq!(
            w.sample(t + Duration::from_secs(i), 100, i % 2 == 0, true),
            None
        );
    }
    for i in 24..44 {
        w.sample(t + Duration::from_secs(i), 100, true, true);
    }
    assert!(w.cap < 16);
    assert_eq!(
        w.sample(t + Duration::from_secs(60), 100, true, true),
        Some(16)
    );
}
