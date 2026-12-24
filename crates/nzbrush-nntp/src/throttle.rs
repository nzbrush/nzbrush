use parking_lot::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::{Mutex as AsyncMutex, Notify};
use tokio::time::Instant;

// One byte costs one second in nanoseconds. Keep fractional credit across grants.
const BYTE_COST: u128 = 1_000_000_000;
const BURST_NS: u128 = 50_000_000;
const GRANTS_PER_SECOND: u64 = 50;

/// Async token-bucket bandwidth limiter.
/// `limit_bps == 0` means unlimited.
pub struct BandwidthLimiter {
    limit_bps: AtomicU64,
    state: Mutex<BucketState>,
    queue: AsyncMutex<()>,
    changed: Notify,
}

struct BucketState {
    credit: u128,
    last_refill: Instant,
}

impl BucketState {
    fn refill(&mut self, rate: u64) {
        let now = Instant::now();
        // Even at 1 B/s a second is enough to fill the bucket.
        let ns = now
            .duration_since(self.last_refill)
            .as_nanos()
            .min(BYTE_COST);
        self.last_refill = now;
        let capacity = (BURST_NS * u128::from(rate)).max(BYTE_COST);
        self.credit = (self.credit + ns * u128::from(rate)).min(capacity);
    }
}

impl BandwidthLimiter {
    pub fn new(limit_bps: u64) -> Self {
        Self {
            limit_bps: AtomicU64::new(limit_bps),
            state: Mutex::new(BucketState {
                credit: 0,
                last_refill: Instant::now(),
            }),
            queue: AsyncMutex::new(()),
            changed: Notify::new(),
        }
    }

    pub fn set_limit(&self, limit_bps: u64) {
        let mut st = self.state.lock();
        let old = self.limit_bps();
        if old == limit_bps {
            return;
        }
        // Accrue elapsed time at the old rate. The next grant caps it at the new rate.
        st.refill(old);
        if limit_bps == 0 {
            st.credit = 0;
        }
        self.limit_bps.store(limit_bps, Ordering::SeqCst);
        drop(st);
        // Only the head sleeps. notify_one retains a permit if it hasn't parked yet.
        self.changed.notify_one();
    }

    pub fn limit_bps(&self) -> u64 {
        self.limit_bps.load(Ordering::Relaxed)
    }

    fn try_grant(&self, remaining: u64) -> Result<u64, Duration> {
        let mut st = self.state.lock();
        let rate = self.limit_bps();
        if rate == 0 {
            return Ok(remaining);
        }
        st.refill(rate);
        let chunk = remaining.min((rate / GRANTS_PER_SECOND).max(1));
        let needed = u128::from(chunk) * BYTE_COST;
        if st.credit < needed {
            let ns = (needed - st.credit).div_ceil(u128::from(rate));
            return Err(Duration::from_nanos(ns as u64));
        }
        let grant = remaining.min((st.credit / BYTE_COST) as u64);
        st.credit -= u128::from(grant) * BYTE_COST;
        Ok(grant)
    }

    /// Serialize requests in FIFO order so a busy pool can finish individual
    /// articles. Report partial grants as they happen. Cancellation drops the
    /// queue position without borrowing any future credit.
    pub async fn consume_with(&self, bytes: u64, mut on_grant: impl FnMut(u64)) {
        if bytes == 0 {
            return;
        }
        if self.limit_bps() == 0 {
            on_grant(bytes);
            return;
        }
        let _turn = self.queue.lock().await;
        let mut remaining = bytes;
        while remaining > 0 {
            match self.try_grant(remaining) {
                Ok(grant) => {
                    remaining -= grant;
                    on_grant(grant);
                }
                Err(wait) => tokio::select! {
                    _ = tokio::time::sleep(wait) => {}
                    _ = self.changed.notified() => {}
                },
            }
        }
    }

    pub async fn consume(&self, bytes: u64) {
        self.consume_with(bytes, |_| {}).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use tokio::time::{sleep, timeout};

    #[tokio::test(start_paused = true)]
    async fn grants_in_fifo_order_at_one_mib_per_second() {
        const MIB: u64 = 1024 * 1024;
        let limiter = BandwidthLimiter::new(MIB);
        let start = Instant::now();
        let grants = RefCell::new(Vec::new());
        tokio::join!(biased;
            limiter.consume_with(3 * MIB / 4, |n| grants.borrow_mut().push((1, n))),
            limiter.consume_with(MIB / 4, |n| grants.borrow_mut().push((2, n)))
        );
        let grants = grants.into_inner();
        let split = grants.partition_point(|&(id, _)| id == 1);
        assert!(grants[..split].iter().all(|&(id, _)| id == 1));
        assert!(grants[split..].iter().all(|&(id, _)| id == 2));
        assert_eq!(
            grants[..split].iter().map(|g| g.1).sum::<u64>(),
            3 * MIB / 4
        );
        assert_eq!(grants[split..].iter().map(|g| g.1).sum::<u64>(), MIB / 4);
        assert!(grants.iter().all(|&(_, n)| n > 0 && n <= MIB / 20));
        assert!((1000..=1010).contains(&start.elapsed().as_millis()));
    }

    #[tokio::test(start_paused = true)]
    async fn idle_burst_is_bounded_and_same_limit_does_not_refill() {
        let limiter = BandwidthLimiter::new(1000);
        sleep(Duration::from_secs(10)).await;
        let start = Instant::now();
        limiter.consume(50).await;
        assert!(start.elapsed().is_zero());
        limiter.set_limit(1000);
        limiter.consume(50).await;
        assert!((50..=55).contains(&start.elapsed().as_millis()));
    }

    #[tokio::test(start_paused = true)]
    async fn cancellation_leaves_no_debt_and_rate_changes_wake_the_head() {
        let limiter = BandwidthLimiter::new(1);
        let mut granted = 0;
        assert!(timeout(
            Duration::from_millis(1100),
            limiter.consume_with(100, |n| granted += n)
        )
        .await
        .is_err());
        assert_eq!(granted, 1);
        let start = Instant::now();
        tokio::join!(biased; limiter.consume(100), async {
            sleep(Duration::from_millis(10)).await;
            limiter.set_limit(1000);
        });
        assert!((109..=115).contains(&start.elapsed().as_millis()));

        limiter.set_limit(1);
        let start = Instant::now();
        tokio::join!(biased; limiter.consume_with(100, |n| granted += n), async {
            sleep(Duration::from_millis(10)).await;
            limiter.set_limit(0);
        });
        assert!(start.elapsed() < Duration::from_millis(20));
        limiter.consume_with(50, |n| granted += n).await;
        assert_eq!(granted, 151);
    }
}
