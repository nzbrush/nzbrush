use std::time::Duration;
#[derive(Debug, Clone, Copy)]
pub struct DiskWriteHistogram {
    buckets: [u32; 192],
    total_ops: u64,
    max_ms: u64,
    max_us: u64,
    sub_ms: [u32; 64],
}

impl Default for DiskWriteHistogram {
    fn default() -> Self {
        Self {
            buckets: [0; 192],
            total_ops: 0,
            max_ms: 0,
            max_us: 0,
            sub_ms: [0; 64],
        }
    }
}

impl DiskWriteHistogram {
    #[inline]
    fn bucket_for_ms(ms: u64) -> usize {
        if ms < 64 {
            ms as usize
        } else if ms < 192 {
            64 + ((ms - 64) / 4) as usize
        } else if ms < 704 {
            96 + ((ms - 192) / 16) as usize
        } else if ms < 2752 {
            128 + ((ms - 704) / 64) as usize
        } else {
            (160 + ((ms - 2752) / 256) as usize).min(191)
        }
    }

    #[inline]
    fn bucket_value_ms(&self, idx: usize) -> u64 {
        if idx < 64 {
            idx as u64
        } else if idx < 96 {
            64 + ((idx - 64) as u64) * 4 + 3
        } else if idx < 128 {
            192 + ((idx - 96) as u64) * 16 + 15
        } else if idx < 160 {
            704 + ((idx - 128) as u64) * 64 + 63
        } else if idx < 191 {
            2752 + ((idx - 160) as u64) * 256 + 255
        } else {
            self.max_ms.max(10_688)
        }
    }

    #[inline]
    pub fn record(&mut self, elapsed: Duration) {
        let ms = elapsed.as_millis() as u64;
        let us = elapsed.as_micros() as u64;
        self.max_us = self.max_us.max(us);
        if ms == 0 {
            let i = if us < 32 {
                us as usize
            } else {
                32 + ((us - 32) / 32) as usize
            };
            self.sub_ms[i] = self.sub_ms[i].saturating_add(1);
        }
        if ms > self.max_ms {
            self.max_ms = ms;
        }
        let idx = Self::bucket_for_ms(ms);
        self.buckets[idx] = self.buckets[idx].saturating_add(1);
        self.total_ops = self.total_ops.saturating_add(1);
    }

    pub fn count(&self) -> u64 {
        self.total_ops
    }
    pub fn max_ms(&self) -> u64 {
        self.max_ms
    }
    pub(super) fn max_us(&self) -> u64 {
        self.max_us
    }
    pub(super) fn p95_us(&self) -> u64 {
        let ms = self.p95_ms();
        if ms > 0 {
            return (ms * 1000 + 999).min(self.max_us);
        }
        let rank = self.total_ops.saturating_mul(95).div_ceil(100);
        let mut seen = 0u64;
        for (i, &count) in self.sub_ms.iter().enumerate() {
            seen += u64::from(count);
            if seen >= rank {
                let upper = if i < 32 { i } else { (i - 31) * 32 + 31 };
                return self.max_us.min(upper as u64);
            }
        }
        self.max_us
    }
    pub fn p95_ms(&self) -> u64 {
        if self.total_ops == 0 {
            return 0;
        }
        let target_rank = self.total_ops.saturating_mul(95).div_ceil(100).max(1);
        let mut cumulative: u64 = 0;
        for (idx, &count) in self.buckets.iter().enumerate() {
            if count == 0 {
                continue;
            }
            cumulative = cumulative.saturating_add(u64::from(count));
            if cumulative >= target_rank {
                return self.bucket_value_ms(idx);
            }
        }
        self.max_ms
    }
}

#[test]
fn tail_and_worst_reservation_are_distinct() {
    let mut hist = DiskWriteHistogram::default();
    for _ in 0..19 {
        hist.record(Duration::from_millis(10));
    }
    hist.record(Duration::from_millis(432));
    assert_eq!((hist.count(), hist.p95_ms(), hist.max_ms()), (20, 10, 432));
}

#[test]
fn microsecond_waits_do_not_disappear() {
    let mut h = DiskWriteHistogram::default();
    for _ in 0..19 {
        h.record(Duration::from_micros(12));
    }
    h.record(Duration::from_micros(999));
    assert_eq!((h.p95_us(), h.max_us()), (12, 999));
}
