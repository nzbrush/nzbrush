//! Per-download wall-clock tails and logical article response times. No samples
//! survive a pause or leak across simultaneous downloads.
use std::time::{Duration, Instant};

#[derive(Default, Debug, Clone, Copy)]
pub(super) struct TailSnapshot {
    pub last_1pct_ms: Option<u64>,
    pub last_16_articles_ms: Option<u64>,
    pub samples: u64,
    pub p50_ms: u64,
    pub p95_ms: u64,
    pub p99_ms: u64,
    pub slowest_ms: u64,
}

pub(super) struct TailMetrics {
    // 16 sub-buckets per power of two, one allocation per stream. Sample
    // costs stay constant even for jobs with millions of articles.
    histogram: Box<[u32]>,
    samples: u64,
    max_ms: u64,
    initial: u64,
    last_percent: Option<Instant>,
    last_sixteen: Option<Instant>,
    last_response: Option<Instant>,
}

impl TailMetrics {
    pub fn new() -> Self {
        Self {
            histogram: vec![0; 512].into_boxed_slice(),
            samples: 0,
            max_ms: 0,
            initial: 0,
            last_percent: None,
            last_sixteen: None,
            last_response: None,
        }
    }

    // Start when the first article actually enters the stream. On resume the
    // denominator excludes articles already verified on disk.
    pub fn start(&mut self, remaining: u64, now: Instant) {
        if self.initial == 0 {
            self.initial = remaining;
            self.advance(remaining, now);
        }
    }

    // Missing articles consume wall time too, even when PAR2 later repairs
    // them. Only valid responses contribute to the latency histogram.
    pub fn terminal(&mut self, total: u64, ok: u64, missing: u64, received_at: Instant) {
        self.advance(
            total.saturating_sub(ok).saturating_sub(missing),
            received_at,
        );
    }

    fn advance(&mut self, remaining: u64, received_at: Instant) {
        if self.initial == 0 {
            return;
        }
        let at = self
            .last_response
            .map_or(received_at, |prev| prev.max(received_at));
        self.last_response = Some(at);
        for (limit, marker) in [
            (self.initial.div_ceil(100), &mut self.last_percent),
            (16, &mut self.last_sixteen),
        ] {
            if remaining > limit {
                // A resume check can invalidate previously verified work.
                *marker = None;
            } else {
                marker.get_or_insert(at);
            }
        }
    }

    // First dispatch to accepted response, including time queued, pipeline
    // head-of-line blocking and failover. Never count a discarded copy.
    pub fn record(&mut self, elapsed: Duration) {
        let ms = elapsed.as_millis().min(u32::MAX as u128) as u32;
        let shift = ms.checked_ilog2().unwrap_or(0).saturating_sub(4);
        let bucket = (shift * 16 + (ms >> shift)) as usize;
        self.histogram[bucket] = self.histogram[bucket].saturating_add(1);
        self.samples += 1;
        self.max_ms = self.max_ms.max(ms as u64);
    }

    fn percentile(&self, pct: u64) -> u64 {
        let mut rank = (self.samples * pct).div_ceil(100);
        for (idx, &n) in self.histogram.iter().enumerate() {
            if rank <= u64::from(n) {
                let shift = (idx / 16).saturating_sub(1);
                let upper = (((idx - shift * 16 + 1) as u64) << shift) - 1;
                return upper.min(self.max_ms);
            }
            rank -= u64::from(n);
        }
        self.max_ms
    }

    pub fn snapshot(&self, complete: bool) -> TailSnapshot {
        let elapsed = |start: Option<Instant>| {
            if !complete || self.initial == 0 {
                return None;
            }
            Some(
                self.last_response?
                    .saturating_duration_since(start?)
                    .as_millis() as u64,
            )
        };
        TailSnapshot {
            last_1pct_ms: elapsed(self.last_percent),
            last_16_articles_ms: elapsed(self.last_sixteen),
            samples: self.samples,
            p50_ms: self.percentile(50),
            p95_ms: self.percentile(95),
            p99_ms: self.percentile(99),
            slowest_ms: self.max_ms,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tail_windows_measure_elapsed_time_and_exclude_incomplete_runs() {
        let start = nzbrush_test_support::epoch();

        for n in [1, 16, 17, 100, 101, 2000] {
            let mut m = TailMetrics::new();
            m.start(n, start);
            for i in 1..=n {
                m.record(Duration::from_millis(7));
                m.advance(n - i, start + Duration::from_millis(i * 7));
            }
            assert_eq!(m.snapshot(false).last_1pct_ms, None);
            let s = m.snapshot(true);
            assert_eq!(s.last_1pct_ms, Some(n.div_ceil(100) * 7));
            assert_eq!(s.last_16_articles_ms, Some(n.min(16) * 7));
        }
    }

    #[test]
    fn terminal_misses_bound_tail_windows_without_adding_latency_samples() {
        let start = nzbrush_test_support::epoch();

        let mut m = TailMetrics::new();
        m.start(17, start);
        m.terminal(17, 0, 1, start + Duration::from_millis(20));
        for ok in 1..=15 {
            m.record(Duration::from_millis(2));
            m.terminal(17, ok, 1, start + Duration::from_millis(20 + ok * 2));
        }
        m.terminal(17, 15, 2, start + Duration::from_millis(550));
        assert_eq!(m.snapshot(false).last_16_articles_ms, None);
        let s = m.snapshot(true);
        assert_eq!(s.last_16_articles_ms, Some(530));
        assert_eq!(s.last_1pct_ms, Some(500));
        assert_eq!((s.samples, s.slowest_ms), (15, 2));

        // A resumed download may have only a single missing article left.
        let mut m = TailMetrics::new();
        m.start(1, start);
        m.terminal(17, 16, 1, start + Duration::from_millis(70));
        assert_eq!(m.snapshot(true).last_1pct_ms, Some(70));
        assert_eq!(m.snapshot(true).samples, 0);
    }

    #[test]
    fn article_percentiles_are_bounded_and_max_is_exact() {
        let mut m = TailMetrics::new();
        assert_eq!(m.snapshot(true).last_16_articles_ms, None);
        for ms in 1..=100 {
            m.record(Duration::from_millis(if ms == 100 { 60_001 } else { ms }));
        }
        let s = m.snapshot(true);
        assert_eq!(s.samples, 100);
        assert!((50..=52).contains(&s.p50_ms));
        assert!((95..=99).contains(&s.p95_ms));
        assert!((99..=104).contains(&s.p99_ms));
        assert_eq!(s.slowest_ms, 60_001);
    }
}
