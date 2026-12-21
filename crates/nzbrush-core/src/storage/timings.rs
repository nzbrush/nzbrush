use std::time::Duration;
#[derive(Debug, Clone, Copy)]
pub struct DiskWriteHistogram {
    buckets: [u32; 192],
    total_ops: u64,
    max_ms: u64,
}

impl Default for DiskWriteHistogram {
    fn default() -> Self {
        Self {
            buckets: [0; 192],
            total_ops: 0,
            max_ms: 0,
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
