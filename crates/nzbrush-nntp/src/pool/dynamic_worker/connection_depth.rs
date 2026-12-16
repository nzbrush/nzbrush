//! Socket-local limiter. Healthy sockets can use all of the provider's window;
//! a persistently slow one stops accumulating commands behind its current BODY.
use std::time::Duration;

#[derive(Default)]
pub(super) struct ConnectionDepth {
    service_us: u64,
    first_byte_us: u64,
    bps: u64,
    slow: u8,
    healthy: u8,
    limit: Option<usize>,
}

fn smooth(old: u64, sample: u64) -> u64 {
    if old == 0 {
        sample
    } else {
        old - old / 4 + sample / 4
    }
}

impl ConnectionDepth {
    pub(super) fn cap(&self, depth: usize) -> usize {
        self.limit.map_or(depth, |limit| depth.min(limit))
    }

    pub(super) fn observe(
        &mut self,
        bytes: u64,
        service: Duration,
        first_byte: Option<Duration>,
        peer_bps: u64,
    ) {
        // Short control files are dominated by latency; don't compare their
        // rates against full-size articles. Ignore local stalls at the caller.
        if bytes < 32 * 1024 || service.is_zero() || peer_bps == 0 {
            return;
        }
        let us = (service.as_micros() as u64).max(1);
        let rate = bytes.saturating_mul(1_000_000) / us;
        self.service_us = smooth(self.service_us, us);
        self.bps = smooth(self.bps, rate);
        if let Some(first) = first_byte {
            self.first_byte_us = smooth(self.first_byte_us, first.as_micros() as u64);
        }
        // Require both sustained and current evidence. Rate normalizes for
        // article size; the latency floor avoids reacting to microbursts.
        let slow = rate < peer_bps / 3
            && self.bps < peer_bps / 3
            && (self.service_us >= 100_000 || self.first_byte_us >= 50_000);
        if slow {
            self.healthy = 0;
            self.slow = self.slow.saturating_add(1);
            match self.slow {
                3 => self.limit = Some(2),
                5 => self.limit = Some(1),
                // At depth one RTT is exposed again. Periodically probe at
                // depth two so this does not become a self-sustaining cap.
                9 => {
                    self.slow = 3;
                    self.limit = Some(2);
                }
                _ => {}
            }
        } else {
            self.slow = 0;
            self.healthy = self.healthy.saturating_add(1);
            if self.healthy >= 2 {
                self.limit = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_depth_requires_sustained_slowdown_and_recovers() {
        let mut depth = ConnectionDepth::default();
        let sample = |d: &mut ConnectionDepth, ms| {
            d.observe(
                256 * 1024,
                Duration::from_millis(ms),
                Some(Duration::from_millis(20)),
                2_000_000,
            );
        };
        for expected in [8, 8, 2, 2, 1, 1, 1, 1, 2] {
            sample(&mut depth, 800);
            assert_eq!(depth.cap(8), expected);
            assert_eq!(depth.cap(1), 1);
        }
        sample(&mut depth, 60);
        assert_eq!(depth.cap(8), 2);
        sample(&mut depth, 60);
        assert_eq!(depth.cap(8), 8);
        for _ in 0..20 {
            depth.observe(1024, Duration::from_secs(1), None, 2_000_000);
            depth.observe(4 * 1024 * 1024, Duration::from_secs(1), None, 2_000_000);
        }
        assert_eq!(depth.cap(8), 8);
    }
}
