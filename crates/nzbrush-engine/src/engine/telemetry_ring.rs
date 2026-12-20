use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

/// Number of samples retained in the in-memory telemetry ring buffer (180 * 5s = 15 minutes).
pub const TELEMETRY_RING_CAPACITY: usize = 180;

/// Target sampling cadence for the background telemetry loop.
pub const TELEMETRY_SAMPLE_INTERVAL: Duration = Duration::from_secs(5);

/// Per-provider snapshot captured inside a [`TelemetrySample`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderSample {
    pub name: String,
    pub bps: u64,
    pub active_conns: u32,
    pub tried_delta: u64,
    pub failed_delta: u64,
}

/// One point-in-time throughput and provider-health sample stored in [`TelemetryRing`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetrySample {
    pub ts: i64,
    pub download_bps: u64,
    /// Measured over the actual interval; the original instantaneous field stays available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_download_bps: Option<u64>,
    pub disk_write_bps: u64,
    pub active_conns: u32,
    pub providers: Vec<ProviderSample>,
}

/// Raw cumulative provider counters passed into [`TelemetryRing`] to compute per-interval deltas.
#[derive(Debug, Clone)]
pub struct ProviderSampleInput {
    pub name: String,
    pub bps: u64,
    pub active_conns: u32,
    pub articles_tried: u64,
    pub articles_failed: u64,
}

/// Bounded in-memory ring buffer storing recent 5-second telemetry samples without touching the
/// download hot path.
#[derive(Debug)]
pub struct TelemetryRing {
    capacity: usize,
    samples: VecDeque<TelemetrySample>,
    initialized: bool,
    last_ts: Option<i64>,
    last_instant: Option<Instant>,
    last_disk_bytes_written: u64,
    last_download_bytes: Option<u64>,
    last_provider_counts: HashMap<String, (u64, u64)>,
}

impl Default for TelemetryRing {
    fn default() -> Self {
        Self::new(TELEMETRY_RING_CAPACITY)
    }
}

impl TelemetryRing {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            samples: VecDeque::with_capacity(cap),
            initialized: false,
            last_ts: None,
            last_instant: None,
            last_disk_bytes_written: 0,
            last_download_bytes: None,
            last_provider_counts: HashMap::new(),
        }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn len(&self) -> usize {
        self.samples.len()
    }

    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    pub fn samples(&self) -> Vec<TelemetrySample> {
        self.samples.iter().cloned().collect()
    }

    /// Return the throughput since the previous cumulative sample. Reset on
    /// counter rollback or non-forward time instead of emitting a spike.
    pub(super) fn record_with_totals(
        &mut self,
        ts: i64,
        now: Instant,
        download: (u64, u64),
        disk_bytes_written: u64,
        active_conns: u32,
        providers_input: &[ProviderSampleInput],
    ) {
        let (instant_bps, total) = download;
        let rate = self
            .last_instant
            .zip(self.last_download_bytes)
            .and_then(|(last, bytes)| {
                let dt = now.saturating_duration_since(last).as_secs_f64();
                (dt > 0.0).then(|| (total.saturating_sub(bytes) as f64 / dt).round() as u64)
            })
            .unwrap_or(0);
        self.record_with_instant(
            ts,
            now,
            instant_bps,
            disk_bytes_written,
            active_conns,
            providers_input,
        );
        self.last_download_bytes = Some(total);
        self.samples.back_mut().unwrap().interval_download_bps = Some(rate);
    }

    /// Record a sample using a monotonic [`Instant`] to compute elapsed seconds for `disk_write_bps`.
    pub fn record_with_instant(
        &mut self,
        ts: i64,
        now: Instant,
        download_bps: u64,
        disk_bytes_written: u64,
        active_conns: u32,
        providers_input: &[ProviderSampleInput],
    ) -> TelemetrySample {
        let elapsed_secs = self
            .last_instant
            .map(|prev| now.saturating_duration_since(prev).as_secs_f64())
            .unwrap_or(0.0);
        self.last_instant = Some(now);
        self.record_with_elapsed(
            ts,
            elapsed_secs,
            download_bps,
            disk_bytes_written,
            active_conns,
            providers_input,
        )
    }

    /// Record a sample using Unix timestamp deltas (`ts - prev_ts`) for deterministic callers/tests.
    pub fn record_at(
        &mut self,
        ts: i64,
        download_bps: u64,
        disk_bytes_written: u64,
        active_conns: u32,
        providers_input: &[ProviderSampleInput],
    ) -> TelemetrySample {
        let elapsed_secs = self
            .last_ts
            .map(|prev| ts.saturating_sub(prev).max(0) as f64)
            .unwrap_or(0.0);
        self.record_with_elapsed(
            ts,
            elapsed_secs,
            download_bps,
            disk_bytes_written,
            active_conns,
            providers_input,
        )
    }

    fn record_with_elapsed(
        &mut self,
        ts: i64,
        elapsed_secs: f64,
        download_bps: u64,
        disk_bytes_written: u64,
        active_conns: u32,
        providers_input: &[ProviderSampleInput],
    ) -> TelemetrySample {
        let disk_write_bps = if !self.initialized {
            0
        } else {
            let delta = disk_bytes_written.saturating_sub(self.last_disk_bytes_written);
            if delta == 0 || !elapsed_secs.is_finite() || elapsed_secs <= 0.0 {
                0
            } else {
                let rate = (delta as f64 / elapsed_secs).round();
                if rate >= u64::MAX as f64 {
                    u64::MAX
                } else {
                    rate.max(0.0) as u64
                }
            }
        };

        let mut next_provider_counts = HashMap::with_capacity(providers_input.len());
        let mut providers = Vec::with_capacity(providers_input.len());
        for p in providers_input {
            let (tried_delta, failed_delta) = if !self.initialized {
                (0, 0)
            } else if let Some(&(prev_tried, prev_failed)) = self.last_provider_counts.get(&p.name)
            {
                (
                    p.articles_tried.saturating_sub(prev_tried),
                    p.articles_failed.saturating_sub(prev_failed),
                )
            } else {
                (p.articles_tried, p.articles_failed)
            };
            next_provider_counts.insert(p.name.clone(), (p.articles_tried, p.articles_failed));
            providers.push(ProviderSample {
                name: p.name.clone(),
                bps: p.bps,
                active_conns: p.active_conns,
                tried_delta,
                failed_delta,
            });
        }

        self.last_download_bytes = None;
        self.initialized = true;
        self.last_ts = Some(ts);
        self.last_disk_bytes_written = disk_bytes_written;
        self.last_provider_counts = next_provider_counts;

        let sample = TelemetrySample {
            ts,
            interval_download_bps: None,
            download_bps,
            disk_write_bps,
            active_conns,
            providers,
        };
        if self.samples.len() == self.capacity {
            self.samples.pop_front();
        }
        self.samples.push_back(sample.clone());
        sample
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interval_download_uses_monotonic_delta_without_changing_raw_speed() {
        let mut ring = TelemetryRing::new(10);
        let start = nzbrush_test_support::epoch();

        for (ms, total, expected) in [
            (0, 1000, 0),
            (6250, 7250, 1000),
            (11250, 7250, 0),
            (16250, 100, 0),
            (16250, 200, 0),
        ] {
            ring.record_with_totals(
                100,
                start + Duration::from_millis(ms),
                (123, total),
                0,
                1,
                &[],
            );
            let sample = ring.samples.back().unwrap();
            assert_eq!(sample.download_bps, 123);
            assert_eq!(sample.interval_download_bps, Some(expected));
        }
    }

    #[test]
    fn telemetry_ring_enforces_capacity_180_fifo() {
        let mut ring = TelemetryRing::default();
        assert_eq!(ring.capacity(), 180);
        assert!(ring.is_empty());

        for i in 0..250i64 {
            ring.record_at(1_700_000_000 + i * 5, (i as u64) * 1000, 0, 2, &[]);
        }

        assert_eq!(ring.len(), 180);
        let history = ring.samples();
        assert_eq!(history.len(), 180);
        assert_eq!(history.first().unwrap().ts, 1_700_000_000 + 70 * 5);
        assert_eq!(history.first().unwrap().download_bps, 70_000);
        assert_eq!(history.last().unwrap().ts, 1_700_000_000 + 249 * 5);
        assert_eq!(history.last().unwrap().download_bps, 249_000);
    }

    #[test]
    fn telemetry_ring_computes_delta_disk_write_bps_and_handles_resets() {
        let mut ring = TelemetryRing::default();

        // First sample establishes baseline without inventing a startup write spike.
        let s0 = ring.record_at(1000, 50_000_000, 500_000_000, 10, &[]);
        assert_eq!(s0.disk_write_bps, 0);

        // +100 MiB over 5s = 20 MiB/s.
        let s1 = ring.record_at(1005, 60_000_000, 500_000_000 + 100 * 1024 * 1024, 12, &[]);
        assert_eq!(s1.disk_write_bps, 20 * 1024 * 1024);

        // Counter unchanged over 5s = 0 B/s.
        let s2 = ring.record_at(1010, 0, 500_000_000 + 100 * 1024 * 1024, 0, &[]);
        assert_eq!(s2.disk_write_bps, 0);

        // Counter reset below previous baseline saturates cleanly to 0 B/s.
        let s3 = ring.record_at(1015, 0, 1024, 0, &[]);
        assert_eq!(s3.disk_write_bps, 0);

        // Subsequent writes resume from the new baseline (+5000 B over 5s = 1000 B/s).
        let s4 = ring.record_at(1020, 1000, 6024, 1, &[]);
        assert_eq!(s4.disk_write_bps, 1000);
    }

    #[test]
    fn telemetry_ring_computes_provider_tried_and_failed_deltas() {
        let mut ring = TelemetryRing::default();

        // Baseline sample with pre-existing cumulative totals yields 0 deltas.
        let s0 = ring.record_at(
            2000,
            10_000,
            0,
            4,
            &[
                ProviderSampleInput {
                    name: "primary".into(),
                    bps: 8_000,
                    active_conns: 3,
                    articles_tried: 1_000,
                    articles_failed: 20,
                },
                ProviderSampleInput {
                    name: "backup".into(),
                    bps: 2_000,
                    active_conns: 1,
                    articles_tried: 500,
                    articles_failed: 5,
                },
            ],
        );
        assert_eq!(s0.providers.len(), 2);
        assert_eq!(s0.providers[0].tried_delta, 0);
        assert_eq!(s0.providers[0].failed_delta, 0);
        assert_eq!(s0.providers[1].tried_delta, 0);
        assert_eq!(s0.providers[1].failed_delta, 0);

        // Next sample records exact per-interval deltas and a newly added provider.
        let s1 = ring.record_at(
            2005,
            15_000,
            0,
            5,
            &[
                ProviderSampleInput {
                    name: "primary".into(),
                    bps: 12_000,
                    active_conns: 4,
                    articles_tried: 1_050,
                    articles_failed: 23,
                },
                ProviderSampleInput {
                    name: "backup".into(),
                    bps: 3_000,
                    active_conns: 1,
                    articles_tried: 510,
                    articles_failed: 12,
                },
                ProviderSampleInput {
                    name: "new-block".into(),
                    bps: 500,
                    active_conns: 1,
                    articles_tried: 4,
                    articles_failed: 1,
                },
            ],
        );
        assert_eq!(s1.providers[0].tried_delta, 50);
        assert_eq!(s1.providers[0].failed_delta, 3);
        assert_eq!(s1.providers[1].tried_delta, 10);
        assert_eq!(s1.providers[1].failed_delta, 7);
        assert_eq!(s1.providers[2].name, "new-block");
        assert_eq!(s1.providers[2].tried_delta, 4);
        assert_eq!(s1.providers[2].failed_delta, 1);

        // After `reset_server_stats`, cumulative counters drop to 0 without underflow.
        let s2 = ring.record_at(
            2010,
            0,
            0,
            0,
            &[ProviderSampleInput {
                name: "primary".into(),
                bps: 0,
                active_conns: 0,
                articles_tried: 0,
                articles_failed: 0,
            }],
        );
        assert_eq!(s2.providers[0].tried_delta, 0);
        assert_eq!(s2.providers[0].failed_delta, 0);
    }
}
