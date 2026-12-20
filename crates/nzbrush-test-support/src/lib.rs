//! Test-only fixtures. Use events for synchronization where available.
//! Synthetic timelines, wall-time measurements and polling serve different purposes.
use std::{
    sync::OnceLock,
    time::{Duration, Instant},
};

/// Stable origin for pure functions that accept explicit timestamps.
/// Derive every sample by adding an offset to this one instant.
pub fn epoch() -> Instant {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    *EPOCH.get_or_init(Instant::now)
}

/// Actual elapsed time for benchmarks, responsiveness checks and stall watchdogs.
pub struct Stopwatch(Instant);
impl Stopwatch {
    pub fn start() -> Self {
        Self(Instant::now())
    }
    pub fn elapsed(&self) -> Duration {
        self.0.elapsed()
    }
    pub fn started_at(&self) -> Instant {
        self.0
    }
}

/// A bounded retry budget for checking externally observable state (e.g. child
/// process, SQLite or loopback server). Check the condition before retrying.
pub struct Poll {
    start: Stopwatch,
    limit: Duration,
}
impl Poll {
    pub fn within(limit: Duration) -> Self {
        Self {
            start: Stopwatch::start(),
            limit,
        }
    }
    pub fn expired(&self) -> bool {
        self.start.elapsed() >= self.limit
    }
    fn backoff(&self) -> Duration {
        let elapsed = self.start.elapsed();
        (elapsed / 8)
            .clamp(Duration::from_millis(1), Duration::from_millis(20))
            .min(self.limit.saturating_sub(elapsed))
    }
    pub async fn retry(&self) {
        tokio::time::sleep(self.backoff()).await;
    }
    pub fn retry_blocking(&self) {
        std::thread::park_timeout(self.backoff());
    }
}

/// Wait for a predicate, evaluating it immediately and once more at the timeout.
pub async fn until(limit: Duration, mut ready: impl FnMut() -> bool) -> bool {
    let budget = Poll::within(limit);
    while !ready() {
        if budget.expired() {
            return ready();
        }
        budget.retry().await;
    }
    true
}

/// Pace simulated I/O, independent of whether the mock runs with paused Tokio time.
pub struct Pacer {
    next: tokio::time::Instant,
}
impl Pacer {
    pub fn start() -> Self {
        Self {
            next: tokio::time::Instant::now(),
        }
    }
    pub fn reserve(&mut self, cost: Duration) -> tokio::time::Instant {
        self.next = self.next.max(tokio::time::Instant::now()) + cost;
        self.next
    }
    pub async fn deliver_at(due: tokio::time::Instant) {
        tokio::time::sleep_until(due).await;
    }
    pub async fn latency(cost: Duration) {
        let due = Self::start().reserve(cost);
        Self::deliver_at(due).await;
    }
}

/// Model a synchronous device or response latency, including early unparks.
pub fn blocking_latency(cost: Duration) {
    let elapsed = Stopwatch::start();
    while let Some(remaining) = cost.checked_sub(elapsed.elapsed()) {
        std::thread::park_timeout(remaining);
    }
}

/// Collect periodic observations without replaying missed ticks in a burst.
pub fn sampler(period: Duration) -> tokio::time::Interval {
    let mut ticker = tokio::time::interval(period);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn serialized_link_charges_each_response_and_does_not_bank_idle_time() {
        let mut link = Pacer::start();
        let cost = Duration::from_secs(1);
        let first = link.reserve(cost);
        let second = link.reserve(cost);
        assert_eq!(second - first, cost);
        tokio::time::advance(4 * cost).await;
        assert_eq!(link.reserve(cost) - second, 3 * cost);
    }

    #[tokio::test]
    async fn polling_checks_ready_state_even_with_no_budget() {
        assert!(until(Duration::ZERO, || true).await);
        assert!(!until(Duration::ZERO, || false).await);
    }
}
