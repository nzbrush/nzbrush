use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

pub(super) const ARTICLE_BUF_MIN_CAP: usize = 64 * 1024;
const MAX_RETAINED_BUF_CAP: usize = 8 * 1024 * 1024;
pub(super) const ARTICLE_BUF_POOL_BUDGET_BYTES: usize = 64 * 1024 * 1024;

pub(super) const NUM_BUCKETS: usize = 5;
pub(super) const BUCKET_CAPS: [usize; NUM_BUCKETS] = [
    128 * 1024,      // Bucket 0: <= 128 KiB
    512 * 1024,      // Bucket 1: <= 512 KiB
    1024 * 1024,     // Bucket 2: <= 1024 KiB (1 MiB)
    2 * 1024 * 1024, // Bucket 3: <= 2048 KiB (2 MiB)
    4 * 1024 * 1024, // Bucket 4: <= 4096 KiB (4 MiB)
];

#[cfg(test)]
pub(super) static POOL_TEST_LOCK: Mutex<()> = Mutex::new(());

/// Lock-free telemetry snapshot for the sharded global article buffer pool.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArticleBufPoolStats {
    pub hits: u64,
    pub misses: u64,
    pub oversize_bypasses: u64,
    pub dropped_over_budget: u64,
    pub retained_bytes: usize,
    pub peak_retained_bytes: usize,
}

#[inline]
const fn acquire_bucket_index(min_cap: usize) -> Option<usize> {
    if min_cap <= BUCKET_CAPS[0] {
        Some(0)
    } else if min_cap <= BUCKET_CAPS[1] {
        Some(1)
    } else if min_cap <= BUCKET_CAPS[2] {
        Some(2)
    } else if min_cap <= BUCKET_CAPS[3] {
        Some(3)
    } else if min_cap <= BUCKET_CAPS[4] {
        Some(4)
    } else {
        None
    }
}

#[inline]
const fn release_bucket_index(cap: usize) -> Option<usize> {
    if cap < BUCKET_CAPS[0] || cap > MAX_RETAINED_BUF_CAP {
        None
    } else if cap >= BUCKET_CAPS[4] {
        Some(4)
    } else if cap >= BUCKET_CAPS[3] {
        Some(3)
    } else if cap >= BUCKET_CAPS[2] {
        Some(2)
    } else if cap >= BUCKET_CAPS[1] {
        Some(1)
    } else {
        Some(0)
    }
}

pub(super) struct ArticleBufPool {
    buckets: [Mutex<Vec<Vec<u8>>>; NUM_BUCKETS],
    retained_bytes: AtomicUsize,
    peak_retained_bytes: AtomicUsize,
    budget_bytes: usize,
    hits: AtomicU64,
    misses: AtomicU64,
    oversize_bypasses: AtomicU64,
    dropped_over_budget: AtomicU64,
}

impl ArticleBufPool {
    pub(super) const fn new(budget_bytes: usize) -> Self {
        Self {
            buckets: [
                Mutex::new(Vec::new()),
                Mutex::new(Vec::new()),
                Mutex::new(Vec::new()),
                Mutex::new(Vec::new()),
                Mutex::new(Vec::new()),
            ],
            retained_bytes: AtomicUsize::new(0),
            peak_retained_bytes: AtomicUsize::new(0),
            budget_bytes,
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            oversize_bypasses: AtomicU64::new(0),
            dropped_over_budget: AtomicU64::new(0),
        }
    }

    #[inline]
    fn try_reserve_budget(&self, add_bytes: usize) -> bool {
        let mut cur = self.retained_bytes.load(Ordering::Relaxed);
        loop {
            let Some(next) = cur.checked_add(add_bytes) else {
                return false;
            };
            if next > self.budget_bytes {
                return false;
            }
            match self.retained_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    self.peak_retained_bytes.fetch_max(next, Ordering::Relaxed);
                    return true;
                }
                Err(actual) => cur = actual,
            }
        }
    }

    pub(super) fn acquire(&self, min_cap: usize) -> Vec<u8> {
        if min_cap < ARTICLE_BUF_MIN_CAP {
            return Vec::with_capacity(min_cap);
        }
        let Some(bucket_idx) = acquire_bucket_index(min_cap) else {
            self.oversize_bypasses.fetch_add(1, Ordering::Relaxed);
            return Vec::with_capacity(min_cap);
        };

        let popped = self.buckets[bucket_idx].lock().pop();
        if let Some(mut buf) = popped {
            let cap = buf.capacity();
            self.retained_bytes.fetch_sub(cap, Ordering::AcqRel);
            self.hits.fetch_add(1, Ordering::Relaxed);
            buf.clear();
            debug_assert!(buf.capacity() >= BUCKET_CAPS[bucket_idx] && buf.capacity() >= min_cap);
            buf
        } else {
            self.misses.fetch_add(1, Ordering::Relaxed);
            Vec::with_capacity(BUCKET_CAPS[bucket_idx])
        }
    }

    pub(super) fn release_one(&self, mut buf: Vec<u8>) {
        let cap = buf.capacity();
        let Some(bucket_idx) = release_bucket_index(cap) else {
            drop(buf);
            return;
        };
        if self.try_reserve_budget(cap) {
            buf.clear();
            self.buckets[bucket_idx].lock().push(buf);
        } else {
            self.dropped_over_budget.fetch_add(1, Ordering::Relaxed);
            drop(buf);
        }
    }

    pub(super) fn release_many<I: IntoIterator<Item = Vec<u8>>>(&self, bufs: I) {
        let mut grouped: [Vec<Vec<u8>>; NUM_BUCKETS] = Default::default();
        let mut total_cap = 0usize;

        for mut buf in bufs {
            let cap = buf.capacity();
            let Some(bucket_idx) = release_bucket_index(cap) else {
                drop(buf);
                continue;
            };
            buf.clear();
            total_cap = total_cap.saturating_add(cap);
            grouped[bucket_idx].push(buf);
        }

        if total_cap == 0 {
            return;
        }

        // Fast path: single atomic budget reservation for the entire batch and <= 1 lock per touched bucket.
        if self.try_reserve_budget(total_cap) {
            for (idx, batch) in grouped.into_iter().enumerate() {
                if !batch.is_empty() {
                    self.buckets[idx].lock().extend(batch);
                }
            }
            return;
        }

        // Partial-fit path when batch crosses remaining budget: keep what fits and drop excess outside locks.
        let mut over_budget_drops = 0u64;
        let mut to_drop: Vec<Vec<u8>> = Vec::new();
        for (idx, batch) in grouped.into_iter().enumerate() {
            if batch.is_empty() {
                continue;
            }
            let mut accepted = Vec::with_capacity(batch.len());
            for buf in batch {
                if self.try_reserve_budget(buf.capacity()) {
                    accepted.push(buf);
                } else {
                    over_budget_drops += 1;
                    to_drop.push(buf);
                }
            }
            if !accepted.is_empty() {
                self.buckets[idx].lock().extend(accepted);
            }
        }
        if over_budget_drops > 0 {
            self.dropped_over_budget
                .fetch_add(over_budget_drops, Ordering::Relaxed);
        }
        drop(to_drop);
    }

    pub(super) fn trim(&self, max_retained_bytes: usize) {
        if max_retained_bytes > 0
            && self.retained_bytes.load(Ordering::Acquire) <= max_retained_bytes
        {
            return;
        }

        let mut to_drop: Vec<Vec<u8>> = Vec::new();
        for bucket in self.buckets.iter().rev() {
            if max_retained_bytes > 0
                && self.retained_bytes.load(Ordering::Acquire) <= max_retained_bytes
            {
                break;
            }
            let mut guard = bucket.lock();
            if max_retained_bytes == 0 {
                if !guard.is_empty() {
                    let drained_bytes: usize = guard.iter().map(Vec::capacity).sum();
                    to_drop.append(&mut *guard);
                    drop(guard);
                    self.retained_bytes
                        .fetch_sub(drained_bytes, Ordering::AcqRel);
                }
            } else {
                let mut popped_bytes = 0usize;
                while self
                    .retained_bytes
                    .load(Ordering::Acquire)
                    .saturating_sub(popped_bytes)
                    > max_retained_bytes
                {
                    let Some(buf) = guard.pop() else {
                        break;
                    };
                    popped_bytes += buf.capacity();
                    to_drop.push(buf);
                }
                drop(guard);
                if popped_bytes > 0 {
                    self.retained_bytes
                        .fetch_sub(popped_bytes, Ordering::AcqRel);
                }
            }
        }
        drop(to_drop);
    }

    pub(super) fn stats(&self) -> ArticleBufPoolStats {
        ArticleBufPoolStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            oversize_bypasses: self.oversize_bypasses.load(Ordering::Relaxed),
            dropped_over_budget: self.dropped_over_budget.load(Ordering::Relaxed),
            retained_bytes: self.retained_bytes.load(Ordering::Relaxed),
            peak_retained_bytes: self.peak_retained_bytes.load(Ordering::Relaxed),
        }
    }

    #[cfg(test)]
    pub(super) fn buffered_count(&self) -> usize {
        self.buckets.iter().map(|b| b.lock().len()).sum()
    }
}

static GLOBAL_ARTICLE_BUF_POOL: ArticleBufPool = ArticleBufPool::new(ARTICLE_BUF_POOL_BUDGET_BYTES);

/// Acquire a cleared reusable article buffer with capacity at least `min_cap`.
///
/// Requests in `64 KiB ..= 4 MiB` map in O(1) to one of 5 sharded quantized size-class buckets
/// (`128 KiB`, `512 KiB`, `1 MiB`, `2 MiB`, `4 MiB`) with zero linear scan and zero reallocation.
#[inline]
pub fn acquire_article_buf(min_cap: usize) -> Vec<u8> {
    GLOBAL_ARTICLE_BUF_POOL.acquire(min_cap)
}

/// Return a finished article buffer (`128 KiB ..= 8 MiB` capacity) to its highest matching
/// size-class bucket if within the 64 MiB global byte budget; otherwise drop it outside all locks.
#[inline]
pub fn release_article_buf(buf: Vec<u8>) {
    GLOBAL_ARTICLE_BUF_POOL.release_one(buf);
}

/// Return a batch of finished article buffers to the sharded pool, acquiring each touched
/// size-class bucket lock at most once across the entire batch.
pub fn release_article_bufs<I: IntoIterator<Item = Vec<u8>>>(bufs: I) {
    GLOBAL_ARTICLE_BUF_POOL.release_many(bufs);
}

/// Evict pooled buffers (starting from the largest size classes) until total retained capacity
/// is at or below `max_retained_bytes`.
pub fn trim_article_buf_pool(max_retained_bytes: usize) {
    GLOBAL_ARTICLE_BUF_POOL.trim(max_retained_bytes);
}

/// Drain all cached article buffers from the global pool so memory is returned to the allocator.
#[inline]
pub fn clear_article_buf_pool() {
    GLOBAL_ARTICLE_BUF_POOL.trim(0);
}

/// Snapshot current lock-free telemetry counters for the global article buffer pool.
#[inline]
pub fn article_buf_pool_stats() -> ArticleBufPoolStats {
    GLOBAL_ARTICLE_BUF_POOL.stats()
}

#[cfg(test)]
pub(super) fn global_pool_buffered_count() -> usize {
    GLOBAL_ARTICLE_BUF_POOL.buffered_count()
}
