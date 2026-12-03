use parking_lot::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Async token-bucket bandwidth limiter.
/// `limit_bps == 0` means unlimited.
pub struct BandwidthLimiter {
    limit_bps: AtomicU64,
    state: Mutex<BucketState>,
}

struct BucketState {
    tokens: f64,
    last_refill: Instant,
}

impl BandwidthLimiter {
    pub fn new(limit_bps: u64) -> Self {
        Self {
            limit_bps: AtomicU64::new(limit_bps),
            state: Mutex::new(BucketState {
                tokens: limit_bps as f64,
                last_refill: Instant::now(),
            }),
        }
    }

    pub fn set_limit(&self, limit_bps: u64) {
        self.limit_bps.store(limit_bps, Ordering::SeqCst);
        let mut st = self.state.lock();
        st.tokens = limit_bps as f64;
        st.last_refill = Instant::now();
    }

    pub fn limit_bps(&self) -> u64 {
        self.limit_bps.load(Ordering::Relaxed)
    }

    /// Consume `bytes` from the token bucket, sleeping asynchronously if needed.
    pub async fn consume(&self, bytes: u64) {
        let mut remaining = bytes as f64;
        while remaining > 0.0 {
            let limit = self.limit_bps.load(Ordering::Relaxed);
            if limit == 0 {
                return;
            }
            let rate = limit as f64;
            let sleep_dur = {
                let mut st = self.state.lock();
                let now = Instant::now();
                let elapsed = now.duration_since(st.last_refill).as_secs_f64();
                st.last_refill = now;
                // Cap burst to 1 second of bandwidth
                st.tokens = (st.tokens + elapsed * rate).min(rate);
                if st.tokens >= remaining {
                    st.tokens -= remaining;
                    remaining = 0.0;
                    None
                } else {
                    if st.tokens > 0.0 {
                        remaining -= st.tokens;
                        st.tokens = 0.0;
                    }
                    let wait_secs = (remaining / rate).clamp(0.005, 0.25);
                    Some(Duration::from_secs_f64(wait_secs))
                }
            };
            if let Some(d) = sleep_dur {
                tokio::time::sleep(d).await;
            }
        }
    }
}
