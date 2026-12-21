use std::fmt;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

const MIN_DECODE_BUDGET_CAPACITY_BYTES: usize = 4096;

/// Runtime-agnostic wakeup hook notified whenever decoded-payload budget bytes are released
/// or a reservation waiter blocks on insufficient capacity.
pub trait DecodePermitWaker: Send + Sync + 'static {
    fn wake_waiters(&self);
    fn on_waiter_blocked(&self) {}
}

/// Atomic byte-level memory budget bounding total resident decoded (or raw in-flight) payloads
/// across NNTP body readers, result channels, decode workers, `FileAssembler` caches, and
/// `DiskWriter` write queues.
pub struct DecodeMemoryBudget {
    capacity_bytes: usize,
    used_bytes: AtomicUsize,
    peak_used_bytes: AtomicUsize,
    waiter_count: AtomicUsize,
    next_waiter_id: AtomicU64,
    wait_us: AtomicU64,
    waiters: parking_lot::Mutex<Vec<(u64, usize)>>,
    waker: Arc<dyn DecodePermitWaker>,
}

impl fmt::Debug for DecodeMemoryBudget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecodeMemoryBudget")
            .field("capacity_bytes", &self.capacity_bytes)
            .field("used_bytes", &self.used_bytes())
            .field("peak_used_bytes", &self.peak_used_bytes())
            .field("waiter_count", &self.waiter_count.load(Ordering::Relaxed))
            .field("max_waiting_bytes", &self.max_waiting_bytes())
            .finish()
    }
}

impl DecodeMemoryBudget {
    pub fn new(capacity_bytes: usize, waker: Arc<dyn DecodePermitWaker>) -> Arc<Self> {
        Arc::new(Self {
            capacity_bytes: capacity_bytes.max(MIN_DECODE_BUDGET_CAPACITY_BYTES),
            used_bytes: AtomicUsize::new(0),
            peak_used_bytes: AtomicUsize::new(0),
            waiter_count: AtomicUsize::new(0),
            next_waiter_id: AtomicU64::new(1),
            wait_us: AtomicU64::new(0),
            waiters: parking_lot::Mutex::new(Vec::new()),
            waker,
        })
    }

    #[inline]
    pub fn capacity_bytes(&self) -> usize {
        self.capacity_bytes
    }

    #[inline]
    pub fn used_bytes(&self) -> usize {
        self.used_bytes.load(Ordering::Acquire)
    }

    #[inline]
    pub fn peak_used_bytes(&self) -> usize {
        self.peak_used_bytes.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn available_bytes(&self) -> usize {
        self.capacity_bytes.saturating_sub(self.used_bytes())
    }

    /// Attempt to reserve `requested_bytes` from this budget without blocking.
    ///
    /// Clamps `charge = requested_bytes.max(1).min(self.capacity_bytes)` so that when
    /// `used_bytes == 0`, even a single segment larger than a small budget succeeds rather than
    /// self-deadlocking; [`DecodeMemoryPermit::adjust_to`] then updates `used_bytes` to the exact
    /// decoded buffer size once known.
    pub fn try_acquire(self: &Arc<Self>, requested_bytes: usize) -> Option<DecodeMemoryPermit> {
        let charge = requested_bytes.max(1).min(self.capacity_bytes);
        let mut cur = self.used_bytes.load(Ordering::Acquire);
        loop {
            let next = cur.checked_add(charge)?;
            if next > self.capacity_bytes {
                return None;
            }
            match self.used_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.peak_used_bytes.fetch_max(next, Ordering::Relaxed);
                    return Some(DecodeMemoryPermit {
                        budget: Arc::clone(self),
                        bytes: charge,
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }

    /// Register an active blocked reservation demand of `needed_bytes` (clamped to
    /// `[1, self.capacity_bytes]`), notifying the downstream consumer via
    /// [`DecodePermitWaker::on_waiter_blocked`] and unregistering automatically on drop.
    pub fn register_waiter(self: &Arc<Self>, needed_bytes: usize) -> DecodeWaiterGuard {
        let clamped = needed_bytes.max(1).min(self.capacity_bytes);
        let id = self.next_waiter_id.fetch_add(1, Ordering::Relaxed);
        {
            let mut waiters = self.waiters.lock();
            waiters.push((id, clamped));
            self.waiter_count.fetch_add(1, Ordering::Release);
        }
        self.waker.on_waiter_blocked();
        DecodeWaiterGuard {
            budget: Arc::clone(self),
            id,
            started: std::time::Instant::now(),
        }
    }

    /// Reservation stalls and cumulative worker wait in microseconds (overlaps across connections).
    pub fn wait_stats(&self) -> (u64, u64) {
        (
            self.next_waiter_id.load(Ordering::Relaxed).wrapping_sub(1),
            self.wait_us.load(Ordering::Relaxed),
        )
    }

    /// In-flight waits are visible here before their duration is settled on drop.
    pub fn active_waiters(&self) -> usize {
        self.waiter_count.load(Ordering::Acquire)
    }

    /// Largest active blocked reservation demand in bytes, or `0` when no waiters are blocked.
    #[inline]
    pub fn max_waiting_bytes(&self) -> usize {
        if self.active_waiters() == 0 {
            return 0;
        }
        self.waiters
            .lock()
            .iter()
            .map(|&(_, b)| b)
            .max()
            .unwrap_or(0)
    }

    fn release_raw(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let prev = self.used_bytes.fetch_sub(bytes, Ordering::AcqRel);
        debug_assert!(
            prev >= bytes,
            "DecodeMemoryBudget underflow: releasing {bytes} from {prev}"
        );
        self.waker.wake_waiters();
    }
}

/// RAII guard tracking an active blocked reservation demand on [`DecodeMemoryBudget`].
#[derive(Debug)]
pub struct DecodeWaiterGuard {
    budget: Arc<DecodeMemoryBudget>,
    id: u64,
    started: std::time::Instant,
}

impl Drop for DecodeWaiterGuard {
    fn drop(&mut self) {
        let mut waiters = self.budget.waiters.lock();
        self.budget
            .wait_us
            .fetch_add(self.started.elapsed().as_micros() as u64, Ordering::Relaxed);
        if let Some(pos) = waiters.iter().position(|&(id, _)| id == self.id) {
            waiters.swap_remove(pos);
            self.budget.waiter_count.fetch_sub(1, Ordering::Release);
        }
    }
}

/// RAII token accounting for resident bytes owned by a single decoded or raw article payload
/// until written to disk by `DiskWriter` or discarded.
#[derive(Debug)]
pub struct DecodeMemoryPermit {
    budget: Arc<DecodeMemoryBudget>,
    bytes: usize,
}

impl DecodeMemoryPermit {
    #[inline]
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Reconcile this permit's accounted charge with the exact resident buffer size `actual_bytes`.
    ///
    /// - When `actual_bytes < self.bytes`, immediately releases the surplus back to the budget and
    ///   wakes waiters.
    /// - When `actual_bytes > self.bytes` (e.g. underestimated NZB `expected_bytes` hint or an
    ///   oversize single segment), unconditionally adds the difference to `used_bytes` so subsequent
    ///   [`DecodeMemoryBudget::try_acquire`] calls remain throttled until the actual bytes drain.
    pub fn adjust_to(&mut self, actual_bytes: usize) {
        if actual_bytes < self.bytes {
            let diff = self.bytes - actual_bytes;
            self.bytes = actual_bytes;
            self.budget.release_raw(diff);
        } else if actual_bytes > self.bytes {
            let diff = actual_bytes - self.bytes;
            self.bytes = actual_bytes;
            let next = self
                .budget
                .used_bytes
                .fetch_add(diff, Ordering::AcqRel)
                .saturating_add(diff);
            self.budget
                .peak_used_bytes
                .fetch_max(next, Ordering::Relaxed);
        }
    }
}

impl Drop for DecodeMemoryPermit {
    fn drop(&mut self) {
        if self.bytes > 0 {
            let to_release = self.bytes;
            self.bytes = 0;
            self.budget.release_raw(to_release);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{
        DiskWriteCommand, DiskWriteEvent, DiskWriter, FileAssembler, StorageMetrics,
    };

    #[derive(Default)]
    struct CountingWaker {
        wakes: AtomicUsize,
        blocked: AtomicUsize,
    }

    impl DecodePermitWaker for CountingWaker {
        fn wake_waiters(&self) {
            self.wakes.fetch_add(1, Ordering::Relaxed);
        }

        fn on_waiter_blocked(&self) {
            self.blocked.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn budget_clamps_oversize_single_request_and_conserves_adjustments() {
        let waker = Arc::new(CountingWaker::default());
        let budget = DecodeMemoryBudget::new(64 * 1024, waker.clone());
        assert_eq!(budget.wait_stats(), (0, 0));
        let waiter = budget.register_waiter(100);
        assert_eq!(budget.active_waiters(), 1);
        assert_eq!(budget.wait_stats(), (1, 0));
        drop(waiter);
        assert_eq!(budget.active_waiters(), 0);
        assert_eq!(budget.wait_stats().0, 1);
        assert_eq!(budget.capacity_bytes(), 64 * 1024);
        assert_eq!(budget.used_bytes(), 0);

        // Oversize single segment must succeed when budget is empty (clamped to capacity)
        // rather than self-deadlocking, then track exact actual bytes via `adjust_to`.
        let mut p1 = budget
            .try_acquire(128 * 1024)
            .expect("empty budget must admit oversize segment");
        assert_eq!(p1.bytes(), 64 * 1024);
        assert_eq!(budget.used_bytes(), 64 * 1024);
        assert!(budget.try_acquire(1).is_none());

        p1.adjust_to(96 * 1024);
        assert_eq!(p1.bytes(), 96 * 1024);
        assert_eq!(budget.used_bytes(), 96 * 1024);
        assert_eq!(budget.peak_used_bytes(), 96 * 1024);
        assert_eq!(budget.available_bytes(), 0);
        assert!(budget.try_acquire(1).is_none());

        // Shrink permit below capacity and verify immediate availability + waker fire.
        p1.adjust_to(24 * 1024);
        assert_eq!(budget.used_bytes(), 24 * 1024);
        assert_eq!(budget.available_bytes(), 40 * 1024);
        assert_eq!(waker.wakes.load(Ordering::Relaxed), 1);

        let p2 = budget.try_acquire(40 * 1024).expect("exact remaining fit");
        assert!(budget.try_acquire(1).is_none());
        drop(p2);
        assert_eq!(budget.used_bytes(), 24 * 1024);
        drop(p1);
        assert_eq!(budget.used_bytes(), 0);
        assert_eq!(budget.peak_used_bytes(), 96 * 1024);
        assert_eq!(waker.wakes.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn permits_flow_through_assembler_and_disk_writer_coalesced_runs() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("permit_flow.bin");
        let metrics = Arc::new(StorageMetrics::default());
        let waker = Arc::new(CountingWaker::default());
        let budget = DecodeMemoryBudget::new(64 * 1024, waker);

        let mut asm = FileAssembler::new(path.clone(), true, 64 * 1024, Arc::clone(&metrics));
        for idx in 0..4u32 {
            let data = vec![(idx + 1) as u8; 8 * 1024];
            let crc = crc32fast::hash(&data);
            let permit = budget.try_acquire(data.len()).unwrap();
            assert!(asm
                .accept_segment_staged_with_permit(
                    idx + 1,
                    u64::from(idx) * 8192,
                    data,
                    crc,
                    32 * 1024,
                    None,
                    Some(permit),
                )
                .unwrap());
        }
        assert_eq!(budget.used_bytes(), 32 * 1024);

        // Duplicate segment must drop its permit immediately without leaking.
        let dup_data = vec![1u8; 8 * 1024];
        let dup_crc = crc32fast::hash(&dup_data);
        let dup_permit = budget.try_acquire(dup_data.len()).unwrap();
        assert_eq!(budget.used_bytes(), 40 * 1024);
        assert!(!asm
            .accept_segment_staged_with_permit(
                1,
                0,
                dup_data,
                dup_crc,
                32 * 1024,
                None,
                Some(dup_permit)
            )
            .unwrap());
        assert_eq!(budget.used_bytes(), 32 * 1024);

        // Coalescing 4 adjacent 8 KiB segments into 1 DiskWriteRun MUST retain all 4 permits
        // until DiskWriter physically writes and releases the batch.
        let batch = asm.take_all_flush_batch(0, "permit_flow.bin").unwrap();
        assert_eq!(batch.runs.len(), 1);
        assert_eq!(batch.runs[0].permits.len(), 4);
        assert_eq!(budget.used_bytes(), 32 * 1024);

        let (mut writer, rx) = DiskWriter::spawn_channel(metrics, None).unwrap();
        writer.send(DiskWriteCommand::WriteBatch(batch)).unwrap();
        match rx.recv().unwrap() {
            DiskWriteEvent::BatchFlushed { queued_bytes, .. } => {
                assert_eq!(queued_bytes, 32 * 1024);
            }
            other => panic!("unexpected event: {other:?}"),
        }
        assert_eq!(budget.used_bytes(), 0);
        writer.shutdown_and_join_blocking();
    }

    #[test]
    fn waiter_demand_tracking_updates_max_waiting_bytes_and_notifies_pressure() {
        let waker = Arc::new(CountingWaker::default());
        let budget = DecodeMemoryBudget::new(32 * 1024 * 1024, waker.clone());
        assert_eq!(budget.max_waiting_bytes(), 0);
        assert_eq!(waker.blocked.load(Ordering::Relaxed), 0);

        let g1 = budget.register_waiter(8 * 1024 * 1024);
        assert_eq!(budget.max_waiting_bytes(), 8 * 1024 * 1024);
        assert_eq!(waker.blocked.load(Ordering::Relaxed), 1);

        let g2 = budget.register_waiter(16 * 1024 * 1024);
        assert_eq!(budget.max_waiting_bytes(), 16 * 1024 * 1024);
        assert_eq!(waker.blocked.load(Ordering::Relaxed), 2);

        // Oversize demand clamps to budget capacity so waiter satisfaction checks remain achievable.
        let g3 = budget.register_waiter(64 * 1024 * 1024);
        assert_eq!(budget.max_waiting_bytes(), 32 * 1024 * 1024);
        assert_eq!(waker.blocked.load(Ordering::Relaxed), 3);

        drop(g3);
        assert_eq!(budget.max_waiting_bytes(), 16 * 1024 * 1024);
        drop(g2);
        assert_eq!(budget.max_waiting_bytes(), 8 * 1024 * 1024);
        drop(g1);
        assert_eq!(budget.max_waiting_bytes(), 0);
    }
}
