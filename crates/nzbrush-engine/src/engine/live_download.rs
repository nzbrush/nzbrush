//! Bounded stream-local samples. A full window is 60 observations, not a
//! duration estimate or a sum of concurrent worker wait times.
use super::NzbEngine;
use parking_lot::Mutex;
use serde::Serialize;
use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

const PERIOD: Duration = Duration::from_millis(500);
const WINDOW: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Signal {
    #[default]
    Unknown,
    Disk,
    Memory,
    Admission,
    RequestLimit,
    ByteLimit,
    AwaitingResponse,
    Tail,
    Draining,
    Handles,
}

#[derive(Clone, Copy, Default, Debug, Serialize)]
pub(super) struct Reading {
    pub signal: Signal,
    pub inflight: usize,
    pub request_limit: usize,
    pub decode_bytes: usize,
    pub decode_limit: usize,
    pub remaining: u64,
    #[serde(flatten)]
    pub writer: nzbrush_core::storage::WriterTimings,
    pub decode_permit_active_waiters: usize,
    pub decode_permit_wait_count: u64,
    pub decode_permit_wait_conn_sum_us: u64,
    pub disk_p95_ms: Option<u64>,
    pub response_gap_ms: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct DownloadPressure {
    pub nzo_id: String,
    #[serde(flatten)]
    reading: Reading,
    pub samples: usize,
    pub matching_samples: usize,
    pub observation_ms: u64,
    pub sample_age_ms: u64,
}

struct Window {
    id: String,
    current: Option<(Instant, Reading)>,
    history: VecDeque<(Instant, Signal)>,
}

#[derive(Default)]
pub(super) struct Registry {
    entries: Mutex<BTreeMap<u64, Window>>,
}

pub(super) struct Probe<'a> {
    registry: &'a Registry,
    key: u64,
    last: Option<Instant>,
}

impl Registry {
    pub fn register(&self, id: &str) -> Probe<'_> {
        let mut entries = self.entries.lock();
        let key = entries.last_key_value().map_or(0, |(k, _)| k + 1);
        entries.insert(
            key,
            Window {
                id: id.to_owned(),
                current: None,
                history: VecDeque::with_capacity(61),
            },
        );
        Probe {
            registry: self,
            key,
            last: None,
        }
    }

    fn snapshot(&self, now: Instant) -> Vec<DownloadPressure> {
        self.entries
            .lock()
            .values()
            .filter_map(|w| {
                let (at, reading) = w.current?;
                let signal = reading.signal;
                let age = now.saturating_duration_since(at);
                // A handle acquisition is an explicit interruptible await. Otherwise
                // stale observations (e.g. a stalled event loop) are not evidence.
                if age > Duration::from_secs(3) && signal != Signal::Handles {
                    return None;
                }
                let mut history = w
                    .history
                    .iter()
                    .filter(|(t, _)| now.saturating_duration_since(*t) < WINDOW);
                let first = history.clone().next().map_or(at, |(t, _)| *t);
                let samples = history.clone().count();
                let matching_samples = history.by_ref().filter(|(_, s)| *s == signal).count();
                Some(DownloadPressure {
                    nzo_id: w.id.clone(),
                    reading,
                    samples,
                    matching_samples,
                    observation_ms: at.saturating_duration_since(first).as_millis() as u64,
                    sample_age_ms: age.as_millis() as u64,
                })
            })
            .collect()
    }
}

impl Probe<'_> {
    #[inline]
    pub fn due(&self, now: Instant) -> bool {
        self.last
            .is_none_or(|last| now.saturating_duration_since(last) >= PERIOD)
    }

    pub fn record(&mut self, now: Instant, reading: Reading) {
        self.last = Some(now);
        let mut entries = self.registry.entries.lock();
        let w = entries.get_mut(&self.key).expect("registered stream");
        while w.history.len() >= 60
            || w.history
                .front()
                .is_some_and(|(t, _)| now.saturating_duration_since(*t) >= WINDOW)
        {
            w.history.pop_front();
        }
        w.history.push_back((now, reading.signal));
        w.current = Some((now, reading));
    }

    pub fn clear_handle_wait(&mut self) {
        self.last = None;
        self.registry
            .entries
            .lock()
            .get_mut(&self.key)
            .expect("registered stream")
            .current = None;
    }
}

impl Drop for Probe<'_> {
    fn drop(&mut self) {
        self.registry.entries.lock().remove(&self.key);
    }
}

impl NzbEngine {
    pub fn provider_adaptive_decisions(
        &self,
    ) -> std::collections::HashMap<String, Vec<nzbrush_nntp::pool::AdaptiveDecision>> {
        self.pool.adaptive_decisions()
    }

    pub fn provider_pipeline_status(
        &self,
    ) -> std::collections::HashMap<String, nzbrush_nntp::pool::ProviderPipelineStatus> {
        self.pool.provider_pipeline_status()
    }

    pub fn download_pressure(&self) -> Vec<DownloadPressure> {
        self.live_downloads.snapshot(Instant::now())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pressure_is_bounded_isolated_and_removed_on_drop() {
        let registry = Registry::default();
        let mut a = registry.register("a");
        let mut b = registry.register("b");
        let start = nzbrush_test_support::epoch();

        for i in 0..=100 {
            let now = start + PERIOD * i;
            assert!(a.due(now));
            a.record(
                now,
                Reading {
                    signal: if i % 2 == 0 {
                        Signal::Disk
                    } else {
                        Signal::Memory
                    },
                    ..Default::default()
                },
            );
            assert!(!a.due(now));
        }
        let now = start + PERIOD * 100;
        b.record(
            now,
            Reading {
                signal: Signal::Handles,
                ..Default::default()
            },
        );
        let rows = registry.snapshot(now);
        assert_eq!(rows.len(), 2);
        assert_eq!((rows[0].samples, rows[0].matching_samples), (60, 30));
        assert_eq!(rows[1].samples, 1);
        assert_eq!(registry.snapshot(now + WINDOW).len(), 1);
        a.record(
            now + PERIOD,
            Reading {
                signal: Signal::Handles,
                ..Default::default()
            },
        );
        a.clear_handle_wait();
        assert_eq!(registry.snapshot(now + PERIOD).len(), 1);
        a.record(now + PERIOD * 2, Reading::default());
        let resumed = &registry.snapshot(now + PERIOD * 2)[0];
        assert_eq!(resumed.samples, 60);
        assert_eq!(resumed.reading.signal, Signal::Unknown);
        b.clear_handle_wait();
        assert!(registry.snapshot(now + WINDOW).is_empty());
        drop(a);
        drop(b);
        assert!(registry.entries.lock().is_empty());
    }
}
