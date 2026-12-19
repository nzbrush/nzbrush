use serde::{Deserialize, Serialize};

/// Final download stream only. Older history entries have no tail report.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DownloadTailTelemetry {
    /// Newly accepted payload bytes and elapsed time, including refetched missing data.
    pub session_bytes: Option<u64>,
    pub session_ms: Option<u64>,
    pub last_1pct_ms: Option<u64>,
    pub last_16_articles_ms: Option<u64>,
    pub article_latency_samples: u64,
    pub article_latency_p50_ms: u64,
    pub article_latency_p95_ms: u64,
    pub article_latency_p99_ms: u64,
    pub slowest_article_ms: u64,
    pub hedges_sent: usize,
    pub hedges_won: usize,
    pub hedge_first_win_ms: Option<u64>,
    pub hedge_copy_wire_bytes: u64,
}

/// Observed download intervals. Byte counts are accepted payload, resource
/// counters are sampled peaks, and pressure is a hint, not a causal claim.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DownloadInterval {
    pub ms: u64,
    pub bytes: u64,
    pub connections: usize,
    pub inflight: usize,
    pub queued: usize,
    pub memory: usize,
    pub signal: String,
    pub pressure_ms: u64,
}

/// Millisecond-resolution job performance telemetry persisted on [`super::HistoryRecord`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobPerfTelemetry {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub timeline: Vec<DownloadInterval>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tail: Option<DownloadTailTelemetry>,
    #[serde(default)]
    pub last_article_received_ms: Option<u64>,
    #[serde(default)]
    pub last_request_finished_ms: Option<u64>,
    #[serde(default)]
    pub network_drain_ms: u64,
    #[serde(default)]
    pub download_drain_ms: u64,
    #[serde(default)]
    pub supplemental_par2_download_ms: u64,
    #[serde(default)]
    pub disk_write_wait_ms: u64,
    #[serde(default)]
    pub disk_write_p95_ms: u64,
    #[serde(default)]
    pub db_commit_ms: u64,
    #[serde(default)]
    pub direct_unpack_ms: u64,
    #[serde(default)]
    pub direct_unpack_drain_ms: u64,
    #[serde(default)]
    pub direct_unpack_queued_peak_vols: usize,
    #[serde(default)]
    pub direct_unpack_queued_peak_bytes: u64,
    #[serde(default)]
    pub direct_unpack_bytes_per_sec: u64,
    #[serde(default)]
    pub par2_verify_ms: u64,
    #[serde(default)]
    pub par2_reread_bytes: u64,
    #[serde(default)]
    pub par2_repair_ms: u64,
    #[serde(default)]
    pub unpack_ms: u64,
    #[serde(default)]
    pub publish_ms: u64,
    #[serde(default)]
    pub script_ms: u64,
    #[serde(default)]
    pub publish_method: Option<String>,
    #[serde(default)]
    pub postproc_total_ms: u64,
    #[serde(default)]
    pub time_to_complete_ms: Option<u64>,
    #[serde(default)]
    pub time_to_complete_wall_ms: Option<u64>,
}

/// Compact per-stage wall-clock timing breakdown (in seconds) persisted on [`super::HistoryRecord`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageTimings {
    #[serde(default)]
    pub download_secs: u64,
    #[serde(default)]
    pub verify_secs: u64,
    #[serde(default)]
    pub repair_secs: u64,
    #[serde(default)]
    pub unpack_secs: u64,
    #[serde(default)]
    pub move_secs: u64,
    #[serde(default)]
    pub script_secs: u64,
}

impl JobPerfTelemetry {
    /// Sustained local contention can set the steady-state rate itself.
    /// Network waits still need evidence of a slowdown or a complete stall.
    pub fn likely_pressure(&self) -> Option<(&str, u64)> {
        let mut rates: Vec<_> = self
            .timeline
            .iter()
            .filter(|p| p.ms >= 500)
            .map(|p| p.bytes.saturating_mul(1000) / p.ms)
            .collect();
        rates.sort_unstable();
        let reference = rates.get(rates.len() * 3 / 4).copied().unwrap_or(0);
        let duration = self
            .timeline
            .iter()
            .fold(0u64, |t, p| t.saturating_add(p.ms));
        let mut times = std::collections::BTreeMap::<&str, (u64, u64)>::new();
        for p in &self.timeline {
            if p.signal.is_empty() || p.ms == 0 {
                continue;
            }
            let rate = p.bytes.saturating_mul(1000) / p.ms;
            let (local, slow) = times.entry(&p.signal).or_default();
            let wait = p.pressure_ms.min(p.ms);
            if matches!(
                p.signal.as_str(),
                "disk" | "memory" | "handles" | "admission" | "decode"
            ) {
                *local = local.saturating_add(wait);
            }
            if p.bytes == 0 || rate < reference.saturating_mul(3) / 4 {
                *slow = slow.saturating_add(wait);
            }
        }
        times
            .into_iter()
            .map(|(signal, (local, slow))| {
                (
                    signal,
                    if local >= duration.div_ceil(5) {
                        local
                    } else {
                        slow
                    },
                )
            })
            .filter(|(_, ms)| *ms >= 2000)
            .max_by_key(|(_, ms)| *ms)
    }
}

#[test]
fn pressure_needs_sustained_slow_samples() {
    let mut perf = JobPerfTelemetry::default();
    let point = DownloadInterval {
        ms: 1000,
        bytes: 1000,
        signal: "awaiting_response".into(),
        pressure_ms: 1000,
        ..Default::default()
    };
    perf.timeline = vec![point; 5];
    assert_eq!(perf.likely_pressure(), None);
    perf.timeline[0].bytes = 0;
    assert_eq!(perf.likely_pressure(), None);
    perf.timeline[1].bytes = 100;
    assert_eq!(perf.likely_pressure(), Some(("awaiting_response", 2000)));
}

#[test]
fn steady_local_pressure_needs_two_seconds_and_twenty_percent() {
    let mut perf = JobPerfTelemetry::default();
    for signal in ["disk", "memory", "handles", "admission", "decode"] {
        let p = DownloadInterval {
            ms: 1000,
            bytes: 20 << 20,
            signal: signal.into(),
            pressure_ms: 1000,
            ..Default::default()
        };
        perf.timeline = vec![p; 11];
        assert_eq!(perf.likely_pressure(), Some((signal, 11000)));
        for p in &mut perf.timeline[2..] {
            p.signal.clear();
        }
        assert_eq!(perf.likely_pressure(), None);
        perf.timeline.pop();
        assert_eq!(perf.likely_pressure(), Some((signal, 2000)));
        perf.timeline.truncate(1);
        assert_eq!(perf.likely_pressure(), None);
    }
}
