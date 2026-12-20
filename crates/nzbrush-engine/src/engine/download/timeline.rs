//! One second buckets, pairwise compacted for long downloads. No per-article
//! allocations or database writes. Keep pressure durations through compaction.
use crate::engine::live_download::Signal;
use nzbrush_core::state::DownloadInterval;
use std::time::Instant;

const MAX: usize = 300;
const LABELS: [&str; 9] = [
    "",
    "disk",
    "memory",
    "handles",
    "decode",
    "retry",
    "tail",
    "awaiting_response",
    "admission",
];

pub(super) fn pressure(signal: Signal, decoding: bool, retrying: bool, limited: bool) -> usize {
    match signal {
        Signal::Disk => 1,
        Signal::Memory => 2,
        Signal::Handles => 3,
        Signal::Draining => 0,
        _ if decoding => 4,
        Signal::Tail | Signal::AwaitingResponse if limited => 0,
        Signal::Tail | Signal::AwaitingResponse if retrying => 5,
        Signal::Tail => 6,
        Signal::AwaitingResponse => 7,
        Signal::Admission => 8,
        // A full request window alone is normal on a healthy saturated link.
        _ => 0,
    }
}

#[derive(Default, Clone, Copy)]
pub(super) struct Reading {
    pub connections: usize,
    pub inflight: usize,
    pub queued: usize,
    pub memory: usize,
    pub signal: usize,
}

#[derive(Default)]
struct Bucket {
    point: DownloadInterval,
    waits: [u64; LABELS.len()],
}
impl Bucket {
    fn add(&mut self, r: Reading, ms: u64, bytes: u64) {
        let p = &mut self.point;
        p.ms += ms;
        p.bytes += bytes;
        p.connections = p.connections.max(r.connections);
        p.inflight = p.inflight.max(r.inflight);
        p.queued = p.queued.max(r.queued);
        p.memory = p.memory.max(r.memory);
        self.waits[r.signal] += ms;
    }

    fn merge(&mut self, other: Self) {
        let p = other.point;
        self.add(
            Reading {
                connections: p.connections,
                inflight: p.inflight,
                queued: p.queued,
                memory: p.memory,
                signal: 0,
            },
            p.ms,
            p.bytes,
        );
        for (a, b) in self.waits.iter_mut().zip(other.waits).skip(1) {
            *a += b;
        }
    }

    fn finish(mut self) -> DownloadInterval {
        let (i, &ms) = self
            .waits
            .iter()
            .enumerate()
            .skip(1)
            .max_by_key(|(_, v)| *v)
            .unwrap();
        if ms > 0 && ms * 2 >= self.point.ms {
            self.point.signal = LABELS[i].into();
            self.point.pressure_ms = ms;
        }
        self.point
    }
}

pub(super) struct Timeline {
    start: Instant,
    elapsed: u64,
    bytes: u64,
    previous: Reading,
    width: u64,
    buckets: Vec<Bucket>,
}
impl Timeline {
    pub fn new(start: Instant) -> Self {
        Self {
            start,
            elapsed: 0,
            bytes: 0,
            previous: Reading::default(),
            width: 1000,
            buckets: Vec::new(),
        }
    }

    pub fn handles(&mut self, now: Instant, bytes: u64, waiting: bool) {
        self.observe(
            now,
            bytes,
            Reading {
                signal: if waiting { 3 } else { 0 },
                ..Default::default()
            },
        );
    }

    pub fn observe(&mut self, now: Instant, bytes: u64, next: Reading) {
        let elapsed = now.saturating_duration_since(self.start).as_millis() as u64;
        let ms = elapsed.saturating_sub(self.elapsed);
        let delta = bytes.saturating_sub(self.bytes);
        if ms > 0 || delta > 0 {
            if self.buckets.last().is_none_or(|b| b.point.ms >= self.width) {
                if self.buckets.len() == MAX {
                    let mut iter = std::mem::take(&mut self.buckets).into_iter();
                    while let Some(mut a) = iter.next() {
                        a.merge(iter.next().unwrap());
                        self.buckets.push(a);
                    }
                    self.width *= 2;
                }
                self.buckets.push(Bucket::default());
            }
            let mut prev = self.previous;
            // Don't extrapolate a stalled main loop. A handle wait is timed explicitly.
            if ms > 2000 && prev.signal != 3 {
                prev = Reading::default();
            }
            self.buckets.last_mut().unwrap().add(prev, ms, delta);
        }
        self.elapsed = elapsed;
        self.bytes = bytes;
        self.previous = next;
    }

    pub fn finish(mut self, now: Instant, bytes: u64) -> Vec<DownloadInterval> {
        self.observe(now, bytes, Reading::default());
        self.buckets.into_iter().map(Bucket::finish).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    #[test]
    fn compaction_preserves_time_bytes_and_pressure() {
        let t = nzbrush_test_support::epoch();

        let mut trace = Timeline::new(t);
        for i in 0..3600 {
            trace.observe(
                t + Duration::from_secs(i),
                i * 100,
                Reading {
                    connections: 8,
                    signal: 1,
                    ..Default::default()
                },
            );
        }
        let v = trace.finish(t + Duration::from_secs(3600), 360000);
        assert!(v.len() <= MAX);
        assert_eq!(v.iter().map(|p| p.ms).sum::<u64>(), 3600000);
        assert_eq!(v.iter().map(|p| p.bytes).sum::<u64>(), 360000);
        assert!(v
            .iter()
            .all(|p| p.connections == 8 && p.signal == "disk" && p.pressure_ms == p.ms));
    }
    #[test]
    fn normal_saturation_and_shaping_are_not_provider_stalls() {
        assert_eq!(pressure(Signal::RequestLimit, false, false, false), 0);
        assert_eq!(pressure(Signal::AwaitingResponse, false, true, true), 0);
        assert_eq!(pressure(Signal::AwaitingResponse, false, true, false), 5);
        assert_eq!(pressure(Signal::ByteLimit, true, false, false), 4);
    }
}
