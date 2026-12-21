//! Per-claim byte progress. Blocking workers bind a meter for the duration of
//! their closure. Inner parallel loops receive just a clone of the byte counter.
//! No filesystem scans, database writes or sampling locks on the I/O path.
use parking_lot::Mutex;
use serde::Serialize;
use std::cell::RefCell;
use std::marker::PhantomData;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Serialize)]
pub struct ProgressSnapshot {
    pub stage: &'static str,
    pub operation: Option<&'static str>,
    pub elapsed_ms: u64,
    pub total_ms: u64,
    pub done_bytes: u64,
    pub total_bytes: Option<u64>,
    pub percentage: Option<f64>,
    pub bytes_per_sec: Option<u64>,
    pub eta_secs: Option<u64>,
}

#[derive(Clone)]
pub struct Meter(Arc<Mutex<Stage>>);

struct Stage {
    status: &'static str,
    since: Instant,
    claimed: Instant,
    batch: Option<Batch>,
}

struct Batch {
    operation: &'static str,
    total: Option<u64>,
    done: Arc<AtomicU64>,
    samples: std::collections::VecDeque<(Instant, u64)>,
}

impl Default for Meter {
    fn default() -> Self {
        let now = Instant::now();
        Self(Arc::new(Mutex::new(Stage {
            status: "Verifying",
            since: now,
            claimed: now,
            batch: None,
        })))
    }
}

impl Meter {
    pub fn set_stage(&self, status: &'static str) {
        let mut stage = self.0.lock();
        if stage.status != status {
            *stage = Stage {
                status,
                since: Instant::now(),
                claimed: stage.claimed,
                batch: None,
            };
        }
    }

    /// Concurrent archive sets share a denominator. A later pass, password
    /// attempt or nested archive starts a fresh operation and rate baseline.
    pub fn start(&self, operation: &'static str, total: Option<u64>) -> Counter {
        let mut stage = self.0.lock();
        let total = total.filter(|n| *n > 0);
        if let Some(batch) = stage
            .batch
            .as_mut()
            .filter(|b| b.operation == operation && b.live())
        {
            batch.total = batch.total.zip(total).and_then(|(a, b)| a.checked_add(b));
            return Counter(Some(batch.done.clone()));
        }
        let done = Arc::new(AtomicU64::new(0));
        stage.batch = Some(Batch {
            operation,
            total,
            done: done.clone(),
            samples: [(Instant::now(), 0)].into(),
        });
        Counter(Some(done))
    }

    pub fn snapshot(&self) -> ProgressSnapshot {
        self.snapshot_at(Instant::now())
    }

    #[cfg(test)]
    pub(crate) fn assert_finished(&self, operation: &str, bytes: u64) {
        let stage = self.0.lock();
        let batch = stage.batch.as_ref().expect("no measured operation");
        assert!(!batch.live());
        assert_eq!(batch.operation, operation);
        assert_eq!(batch.total, Some(bytes));
        assert_eq!(batch.done.load(Ordering::Relaxed), bytes);
    }

    fn snapshot_at(&self, now: Instant) -> ProgressSnapshot {
        let mut stage = self.0.lock();
        let mut out = ProgressSnapshot {
            stage: stage.status,
            operation: None,
            elapsed_ms: now.saturating_duration_since(stage.since).as_millis() as u64,
            total_ms: now.saturating_duration_since(stage.claimed).as_millis() as u64,
            done_bytes: 0,
            total_bytes: None,
            percentage: None,
            bytes_per_sec: None,
            eta_secs: None,
        };
        let Some(batch) = stage.batch.as_mut().filter(|b| b.live()) else {
            return out;
        };
        let done = batch.done.load(Ordering::Relaxed);
        out.operation = Some(batch.operation);
        out.done_bytes = done;
        // An incorrect length in an archive must not become a false 100%.
        out.total_bytes = batch.total.filter(|&n| n >= done);
        out.percentage = out
            .total_bytes
            .map(|n| ((done as f64 / n as f64) * 1000.).floor() / 10.);
        out.bytes_per_sec = batch.rate(now, done);
        out.eta_secs = out
            .total_bytes
            .zip(out.bytes_per_sec)
            .and_then(|(n, bps)| (bps > 0).then(|| (n - done).div_ceil(bps)));
        out
    }

    /// Install inside the actual blocking thread (including isolated nice/ioprio workers).
    pub fn with_worker<T>(&self, f: impl FnOnce() -> T) -> T {
        struct Reset(Option<Meter>);
        impl Drop for Reset {
            fn drop(&mut self) {
                WORKER.set(self.0.take());
            }
        }
        let _reset = Reset(WORKER.replace(Some(self.clone())));
        f()
    }
}

impl Batch {
    fn live(&self) -> bool {
        Arc::strong_count(&self.done) > 1
    }

    fn rate(&mut self, now: Instant, done: u64) -> Option<u64> {
        // Retain a five-second moving window regardless of UI polling cadence.
        if self
            .samples
            .back()
            .is_some_and(|(at, _)| now.saturating_duration_since(*at) >= Duration::from_millis(200))
        {
            self.samples.push_back((now, done));
        }
        while self.samples.len() > 2
            && now.saturating_duration_since(self.samples[1].0) >= Duration::from_secs(5)
        {
            self.samples.pop_front();
        }
        let (at, base) = *self.samples.front()?;
        let span = now.saturating_duration_since(at);
        (span >= Duration::from_millis(200))
            .then(|| (done.saturating_sub(base) as f64 / span.as_secs_f64()) as u64)
    }
}

#[derive(Default, Clone)]
pub struct Counter(Option<Arc<AtomicU64>>);

impl Counter {
    #[inline]
    pub fn add(&self, bytes: u64) {
        if let Some(n) = &self.0 {
            n.fetch_add(bytes, Ordering::Relaxed);
        }
    }
}

thread_local! {
    static WORKER: RefCell<Option<Meter>> = const {RefCell::new(None)};
    static CURRENT: RefCell<Counter> = const {RefCell::new(Counter(None))};
}

/// The guard must not move to another thread. Inner helpers can report chunks
/// without threading an extra parameter through every archive implementation.
#[must_use]
pub struct Scope(Counter, PhantomData<Rc<()>>);

impl Drop for Scope {
    fn drop(&mut self) {
        CURRENT.set(std::mem::take(&mut self.0));
    }
}

pub fn track(operation: &'static str, total: Option<u64>) -> Scope {
    let counter = WORKER.with_borrow(|m| {
        m.as_ref()
            .map(|m| m.start(operation, total))
            .unwrap_or_default()
    });
    Scope(CURRENT.replace(counter), PhantomData)
}

pub fn counter() -> Counter {
    CURRENT.with_borrow(Clone::clone)
}

#[inline]
pub fn advance(bytes: u64) {
    CURRENT.with_borrow(|counter| counter.add(bytes));
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn concurrent_work_is_isolated_and_stalled_rates_have_no_eta() {
        let meter = Meter::default();
        meter.set_stage("Unpacking");
        let first = meter.start("unpack", Some(60));
        let second = meter.start("unpack", Some(40));
        let now = meter.0.lock().batch.as_ref().unwrap().samples[0].0;
        first.add(20);
        second.add(5);
        assert_eq!(meter.snapshot_at(now).eta_secs, None);
        let snap = meter.snapshot_at(now + Duration::from_secs(1));
        assert_eq!(
            (snap.percentage, snap.bytes_per_sec, snap.eta_secs),
            (Some(25.), Some(25), Some(3))
        );
        drop(first);
        let stalled = meter.snapshot_at(now + Duration::from_secs(7));
        assert_eq!((stalled.bytes_per_sec, stalled.eta_secs), (Some(0), None));
        meter.set_stage("RunningScript");
        second.add(10);
        assert!(meter.snapshot().percentage.is_none());
        assert_eq!(meter.snapshot().stage, "RunningScript");
    }
    #[test]
    fn scopes_reset_after_unwind_and_never_invent_a_length() {
        let meter = Meter::default();
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            meter.with_worker(|| {
                let _work = track("hash", None);
                advance(12);
                assert_eq!(meter.snapshot().done_bytes, 12);
                assert_eq!(meter.snapshot().percentage, None);
                panic!("simulated exit");
            })
        }));
        let _other = track("move", Some(33));
        advance(11);
        assert_eq!(meter.snapshot().operation, None);
    }
}
