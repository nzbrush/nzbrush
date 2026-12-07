use crate::error::{NzbError, Result};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{IoSlice, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

const ARTICLE_BUF_POOL_MAX_COUNT: usize = 36;
const ARTICLE_BUF_MIN_CAP: usize = 64 * 1024;
const ARTICLE_BUF_MAX_CAP: usize = 2 * 1024 * 1024;

static ARTICLE_BUF_POOL: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());

/// Acquire a cleared reusable article buffer with capacity at least `min_cap`.
///
/// Buffers sized in `64 KiB ..= 2 MiB` are served from a bounded global pool (up to 36 buffers)
/// to avoid repeated large-allocation page faults across article fetches and yEnc decodes.
pub fn acquire_article_buf(min_cap: usize) -> Vec<u8> {
    if !(ARTICLE_BUF_MIN_CAP..=ARTICLE_BUF_MAX_CAP).contains(&min_cap) {
        return Vec::with_capacity(min_cap);
    }

    let popped = {
        let mut pool = ARTICLE_BUF_POOL.lock();
        let mut best_fit: Option<(usize, usize)> = None;
        let mut largest_within_2x: Option<(usize, usize)> = None;

        // Scan in reverse so equal-capacity ties prefer the most recently released (cache-warm) buffer.
        for (idx, buf) in pool.iter().enumerate().rev() {
            let cap = buf.capacity();
            if cap >= min_cap {
                if best_fit.is_none_or(|(_, best_cap)| cap < best_cap) {
                    best_fit = Some((idx, cap));
                    if cap == min_cap {
                        break;
                    }
                }
            } else if cap.saturating_mul(2) >= min_cap
                && largest_within_2x.is_none_or(|(_, max_cap)| cap > max_cap)
            {
                largest_within_2x = Some((idx, cap));
            }
        }

        best_fit
            .or(largest_within_2x)
            .map(|(idx, _)| pool.swap_remove(idx))
    };

    if let Some(mut buf) = popped {
        buf.clear();
        if buf.capacity() < min_cap {
            buf.reserve_exact(min_cap);
        }
        buf
    } else {
        Vec::with_capacity(min_cap)
    }
}

/// Return a finished article buffer to the bounded global pool if its capacity is within
/// `64 KiB ..= 2 MiB` and the pool has fewer than 36 buffers; otherwise drop it outside the lock.
pub fn release_article_buf(mut buf: Vec<u8>) {
    let cap = buf.capacity();
    if (ARTICLE_BUF_MIN_CAP..=ARTICLE_BUF_MAX_CAP).contains(&cap) {
        buf.clear();
        let mut pool = ARTICLE_BUF_POOL.lock();
        if pool.len() < ARTICLE_BUF_POOL_MAX_COUNT {
            pool.push(buf);
            return;
        }
        drop(pool);
    }
    drop(buf);
}

/// Drain all cached article buffers from the global pool (e.g. when a download phase ends)
/// so memory is returned to the allocator before post-processing or idle periods.
pub fn clear_article_buf_pool() {
    let drained = {
        let mut pool = ARTICLE_BUF_POOL.lock();
        std::mem::take(&mut *pool)
    };
    drop(drained);
}

/// Half-open byte range `[start, end)` representing verified data written or cached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByteRange {
    pub start: u64,
    pub end: u64,
}

/// Set of merged non-overlapping half-open byte intervals `[start, end)`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RangeSet {
    /// Sorted, disjoint, non-adjacent intervals: start -> end.
    intervals: BTreeMap<u64, u64>,
}

impl RangeSet {
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert `[start, end)`, merging any overlapping or adjacent intervals in `O(log N + k)` time
    /// without full-tree walks or heap allocations.
    /// Returns the number of *newly* covered bytes (`0` if completely duplicate).
    pub fn insert(&mut self, start: u64, end: u64) -> u64 {
        use std::ops::Bound::{Excluded, Included};
        if end <= start {
            return 0;
        }

        let prev = self
            .intervals
            .range(..=start)
            .next_back()
            .map(|(&s, &e)| (s, e));
        if let Some((s_prev, e_prev)) = prev {
            if e_prev >= end {
                return 0;
            }
            if e_prev >= start {
                let mut new_end = end;
                let mut removed_bytes = e_prev - s_prev;
                let mut stack_keys = [0u64; 16];
                let mut stack_len = 0usize;
                let mut overflow_keys: Vec<u64> = Vec::new();

                for (&s, &e) in self.intervals.range((Excluded(start), Included(end))) {
                    removed_bytes += e - s;
                    if e > new_end {
                        new_end = e;
                    }
                    if stack_len < stack_keys.len() {
                        stack_keys[stack_len] = s;
                        stack_len += 1;
                    } else {
                        overflow_keys.push(s);
                    }
                }
                for &k in &stack_keys[..stack_len] {
                    self.intervals.remove(&k);
                }
                for k in overflow_keys {
                    self.intervals.remove(&k);
                }
                if let Some(slot) = self.intervals.get_mut(&s_prev) {
                    *slot = new_end;
                }
                return (new_end - s_prev) - removed_bytes;
            }
        }

        let mut new_end = end;
        let mut removed_bytes = 0u64;
        let mut stack_keys = [0u64; 16];
        let mut stack_len = 0usize;
        let mut overflow_keys: Vec<u64> = Vec::new();

        for (&s, &e) in self.intervals.range(start..=end) {
            removed_bytes += e - s;
            if e > new_end {
                new_end = e;
            }
            if stack_len < stack_keys.len() {
                stack_keys[stack_len] = s;
                stack_len += 1;
            } else {
                overflow_keys.push(s);
            }
        }
        for &k in &stack_keys[..stack_len] {
            self.intervals.remove(&k);
        }
        for k in overflow_keys {
            self.intervals.remove(&k);
        }
        self.intervals.insert(start, new_end);
        (new_end - start) - removed_bytes
    }

    pub fn remove_range(&mut self, start: u64, end: u64) {
        use std::ops::Bound::Excluded;
        if end <= start {
            return;
        }
        let mut overlapping: Vec<(u64, u64)> = Vec::new();
        if let Some((&s, &e)) = self.intervals.range(..=start).next_back() {
            if e > start {
                overlapping.push((s, e));
            }
        }
        for (&s, &e) in self.intervals.range((Excluded(start), Excluded(end))) {
            overlapping.push((s, e));
        }

        for (s, e) in overlapping {
            self.intervals.remove(&s);
            if s < start {
                self.intervals.insert(s, start);
            }
            if e > end {
                self.intervals.insert(end, e);
            }
        }
    }

    pub fn contains_range(&self, start: u64, end: u64) -> bool {
        if end <= start {
            return true;
        }
        self.intervals
            .range(..=start)
            .next_back()
            .is_some_and(|(_, &e)| e >= end)
    }

    pub fn covered_bytes(&self) -> u64 {
        self.intervals.iter().map(|(&s, &e)| e - s).sum()
    }

    pub fn is_complete(&self, total_size: u64) -> bool {
        if total_size == 0 {
            return true;
        }
        self.intervals.len() == 1
            && self
                .intervals
                .get(&0)
                .map(|&e| e >= total_size)
                .unwrap_or(false)
    }

    /// Returns contiguous prefix length starting at byte 0.
    pub fn contiguous_prefix(&self) -> u64 {
        self.intervals.get(&0).copied().unwrap_or(0)
    }

    /// If `pos` lies inside or at the start of a covered interval `[s, e)`, returns `e`;
    /// otherwise returns `pos`.
    pub fn advance_over_covered(&self, pos: u64) -> u64 {
        if let Some((&s, &e)) = self.intervals.range(..=pos).next_back() {
            if s <= pos && e > pos {
                return e;
            }
        }
        pos
    }

    pub fn missing_ranges(&self, total_size: u64) -> Vec<ByteRange> {
        let mut missing = Vec::new();
        let mut cursor = 0u64;
        for (&s, &e) in &self.intervals {
            if s >= total_size {
                break;
            }
            if s > cursor {
                missing.push(ByteRange {
                    start: cursor,
                    end: s.min(total_size),
                });
            }
            cursor = cursor.max(e);
        }
        if cursor < total_size {
            missing.push(ByteRange {
                start: cursor,
                end: total_size,
            });
        }
        missing
    }

    pub fn intervals(&self) -> Vec<ByteRange> {
        self.intervals
            .iter()
            .map(|(&start, &end)| ByteRange { start, end })
            .collect()
    }
}

/// Verified segment record stored for crash recovery & reconciliation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedSegmentRecord {
    pub seg_number: u32,
    pub offset: u64,
    pub len: u64,
    pub crc32: u32,
}

/// Deterministic fault injection points for crash/disk-full testing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageFault {
    FailBeforeWrite,
    FailAfterWriteBeforeSync,
    DiskFullTemp,
}

/// Global I/O & cache telemetry for benchmarking.
#[derive(Debug, Default)]
pub struct StorageMetrics {
    pub current_cache_bytes: AtomicUsize,
    pub peak_cache_bytes: AtomicUsize,
    pub total_bytes_written: AtomicU64,
    pub total_write_ops: AtomicU64,
    pub total_bytes_read: AtomicU64,
    pub total_read_ops: AtomicU64,
    pub cache_flushes: AtomicU64,
    pub direct_write_fallbacks: AtomicU64,
}

impl StorageMetrics {
    pub fn record_cache_add(&self, delta: usize) {
        let now = self.current_cache_bytes.fetch_add(delta, Ordering::SeqCst) + delta;
        let mut peak = self.peak_cache_bytes.load(Ordering::Relaxed);
        while now > peak {
            match self.peak_cache_bytes.compare_exchange_weak(
                peak,
                now,
                Ordering::SeqCst,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(p) => peak = p,
            }
        }
    }

    pub fn record_cache_sub(&self, delta: usize) {
        let _ = self.current_cache_bytes.try_update(
            Ordering::SeqCst,
            Ordering::SeqCst,
            |cur| Some(cur.saturating_sub(delta)),
        );
    }

    pub fn record_write(&self, bytes: u64) {
        self.total_bytes_written.fetch_add(bytes, Ordering::Relaxed);
        self.total_write_ops.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_read(&self, bytes: u64) {
        self.total_bytes_read.fetch_add(bytes, Ordering::Relaxed);
        self.total_read_ops.fetch_add(1, Ordering::Relaxed);
    }
}

/// Live callback queried before/after storage flushes for deterministic fault injection.
pub type StorageFaultProbe = Arc<dyn Fn() -> Option<StorageFault> + Send + Sync>;

/// File assembly writer supporting Direct Write (sparse positional writes with vectored I/O)
/// and Article Cache with memory cap & backpressure.
pub struct FileAssembler {
    path: PathBuf,
    direct_write: bool,
    cache_limit_bytes: usize,
    total_size: Option<u64>,
    declared_file_crc32: Option<u32>,
    /// Persistent open file handle (opened lazily without truncating existing data).
    open_file: Option<File>,
    /// Buffered chunks awaiting flush: offset -> data bytes.
    pending_cache: BTreeMap<u64, Vec<u8>>,
    cached_bytes: usize,
    /// Ranges verified and durably written to disk.
    written_ranges: RangeSet,
    /// Ranges verified (either written to disk or currently in cache).
    verified_ranges: RangeSet,
    /// Verified segments map: seg_number -> record.
    verified_segments: BTreeMap<u32, VerifiedSegmentRecord>,
    /// Sequential write cursor (used when direct_write is false).
    seq_cursor: u64,
    /// Optional fault probe for deterministic storage-failure tests.
    fault_probe: Option<StorageFaultProbe>,
    metrics: Arc<StorageMetrics>,
}

impl FileAssembler {
    pub fn new(
        path: PathBuf,
        direct_write: bool,
        cache_limit_bytes: usize,
        metrics: Arc<StorageMetrics>,
    ) -> Self {
        Self {
            path,
            direct_write,
            cache_limit_bytes: cache_limit_bytes.max(4096),
            total_size: None,
            declared_file_crc32: None,
            open_file: None,
            pending_cache: BTreeMap::new(),
            cached_bytes: 0,
            written_ranges: RangeSet::new(),
            verified_ranges: RangeSet::new(),
            verified_segments: BTreeMap::new(),
            seq_cursor: 0,
            fault_probe: None,
            metrics,
        }
    }

    /// Open an existing partial file (preserving its contents) or create it lazily on first write.
    pub fn open_or_create(
        path: PathBuf,
        direct_write: bool,
        cache_limit_bytes: usize,
        metrics: Arc<StorageMetrics>,
    ) -> Self {
        Self::new(path, direct_write, cache_limit_bytes, metrics)
    }

    /// Record a verified byte range `[offset, offset + len)` that already exists on disk.
    pub fn record_existing_verified_range(&mut self, offset: u64, len: u64) {
        if len == 0 {
            return;
        }
        let end = offset.saturating_add(len);
        self.written_ranges.insert(offset, end);
        self.verified_ranges.insert(offset, end);
        self.seq_cursor = self.written_ranges.contiguous_prefix();
    }

    /// Record multiple verified `(offset, len)` byte ranges that already exist on disk.
    pub fn mark_preexisting_ranges(&mut self, ranges: &[(u64, u64)]) {
        for &(offset, len) in ranges {
            self.record_existing_verified_range(offset, len);
        }
    }

    /// Restore persisted verified segment records after a clean restart without re-reading disk,
    /// enabling zero-reread whole-file CRC32 combination on [`Self::finalize`].
    pub fn restore_verified_segments(&mut self, persisted_segments: Vec<VerifiedSegmentRecord>) {
        for seg in persisted_segments {
            if seg.len == 0 {
                continue;
            }
            let end = seg.offset.saturating_add(seg.len);
            self.written_ranges.insert(seg.offset, end);
            self.verified_ranges.insert(seg.offset, end);
            self.verified_segments.insert(seg.seg_number, seg);
        }
        self.seq_cursor = self.written_ranges.contiguous_prefix();
    }

    /// Release the persistent open file handle after flushing so on-disk metadata (`len`, `mtime`)
    /// is finalized before recording a clean-shutdown checkpoint.
    pub fn close_open_file(&mut self) {
        self.open_file = None;
    }

    /// Set expected file metadata (useful when resuming pre-existing partial files on disk).
    pub fn set_expected_meta(
        &mut self,
        total_size: Option<u64>,
        declared_file_crc32: Option<u32>,
    ) {
        if let Some(sz) = total_size {
            self.total_size = Some(sz);
        }
        if let Some(crc) = declared_file_crc32 {
            self.declared_file_crc32 = Some(crc);
        }
    }

    fn ensure_open_file(&mut self) -> Result<&mut File> {
        if self.open_file.is_none() {
            if let Some(parent) = self.path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let file = OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(&self.path)
                .map_err(map_disk_err)?;
            self.open_file = Some(file);
        }
        Ok(self.open_file.as_mut().unwrap())
    }

    /// Attach a live fault-injection probe queried on storage flushes.
    pub fn with_fault_probe(mut self, probe: StorageFaultProbe) -> Self {
        self.fault_probe = Some(probe);
        self
    }

    fn current_fault(&self) -> Option<StorageFault> {
        self.fault_probe.as_ref().and_then(|probe| probe())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn total_size(&self) -> Option<u64> {
        self.total_size
    }

    pub fn declared_file_crc32(&self) -> Option<u32> {
        self.declared_file_crc32
    }

    pub fn verified_ranges(&self) -> &RangeSet {
        &self.verified_ranges
    }

    /// Snapshot the flushed on-disk ranges and metadata for a clean resume checkpoint.
    /// Returns `None` if no bytes have been flushed to disk yet.
    pub fn resume_checkpoint(&self) -> Option<FileResumeCheckpoint> {
        if self.written_ranges.covered_bytes() == 0 {
            return None;
        }
        let ranges = self
            .written_ranges
            .intervals()
            .into_iter()
            .map(|r| (r.start, r.end - r.start))
            .collect();
        Some(FileResumeCheckpoint {
            ranges,
            total_size: self.total_size,
            declared_crc32: self.declared_file_crc32,
        })
    }

    pub fn verified_segments(&self) -> &BTreeMap<u32, VerifiedSegmentRecord> {
        &self.verified_segments
    }

    pub fn cached_bytes(&self) -> usize {
        self.cached_bytes
    }

    /// Accept a verified decoded segment. Idempotent if the same segment/range was already verified.
    /// Returns `true` if new bytes were accepted, `false` if duplicate.
    pub fn write_segment(
        &mut self,
        seg_number: u32,
        offset: u64,
        data: Vec<u8>,
        seg_crc32: u32,
        total_size: u64,
        declared_file_crc32: Option<u32>,
    ) -> Result<bool> {
        if let Some(prev_total) = self.total_size {
            if prev_total != total_size {
                release_article_buf(data);
                return Err(NzbError::Integrity(format!(
                    "Conflicting total file size across segments: {prev_total} vs {total_size}"
                )));
            }
        } else {
            self.total_size = Some(total_size);
        }

        if let Some(fcrc) = declared_file_crc32 {
            self.declared_file_crc32 = Some(fcrc);
        }

        let len = data.len() as u64;
        let Some(end) = offset.checked_add(len) else {
            release_article_buf(data);
            return Err(NzbError::Integrity("Segment offset overflow".into()));
        };
        if end > total_size {
            release_article_buf(data);
            return Err(NzbError::Integrity(format!(
                "Segment range [{offset}, {end}) exceeds total file size {total_size}"
            )));
        }

        // Idempotent duplicate check
        if self.verified_segments.contains_key(&seg_number)
            || self.verified_ranges.contains_range(offset, end)
        {
            release_article_buf(data);
            return Ok(false);
        }

        let rec = VerifiedSegmentRecord {
            seg_number,
            offset,
            len,
            crc32: seg_crc32,
        };

        // Insert into article cache
        let chunk_len = data.len();
        self.pending_cache.insert(offset, data);
        self.cached_bytes += chunk_len;
        self.metrics.record_cache_add(chunk_len);

        self.verified_ranges.insert(offset, end);
        self.verified_segments.insert(seg_number, rec);

        // Flush under cache pressure or when contiguous in sequential mode
        if self.cached_bytes >= self.cache_limit_bytes || !self.direct_write {
            self.flush_available()?;
        }

        Ok(true)
    }

    /// Flush cached ranges to disk using vectored writes for contiguous runs without
    /// allocating merged multi-megabyte buffers.
    pub fn flush_available(&mut self) -> Result<()> {
        if self.pending_cache.is_empty() {
            return Ok(());
        }

        let keys_to_flush: Vec<u64> = if self.direct_write {
            self.pending_cache.keys().copied().collect()
        } else {
            // In sequential mode, advance across already-written ranges so prior spills never
            // stall sequential flushing. If cache pressure remains at or above the limit, spill all.
            self.seq_cursor = self.written_ranges.contiguous_prefix();
            let mut seq_keys = Vec::new();
            let mut seq_bytes = 0usize;
            let mut cursor = self.written_ranges.advance_over_covered(self.seq_cursor);
            for (&off, buf) in &self.pending_cache {
                if off < cursor {
                    seq_keys.push(off);
                    seq_bytes += buf.len();
                    let end = off + buf.len() as u64;
                    if end > cursor {
                        cursor = self.written_ranges.advance_over_covered(end);
                    }
                } else if off == cursor {
                    seq_keys.push(off);
                    seq_bytes += buf.len();
                    cursor = self.written_ranges.advance_over_covered(off + buf.len() as u64);
                } else {
                    break;
                }
            }
            if self.cached_bytes >= self.cache_limit_bytes
                && (seq_keys.is_empty()
                    || self.cached_bytes.saturating_sub(seq_bytes) >= self.cache_limit_bytes)
            {
                self.pending_cache.keys().copied().collect()
            } else {
                seq_keys
            }
        };

        if keys_to_flush.is_empty() {
            return Ok(());
        }

        self.flush_keys(keys_to_flush)
    }

    /// In `direct_write` mode, prefer flushing only the contiguous prefix starting at `seq_cursor`
    /// once at least `min_seq_bytes` are ready so disk writes land sequentially without creating
    /// sparse holes on copy-on-write filesystems (e.g. APFS). Only spill non-contiguous ranges past
    /// a gap if total cached bytes still reach `spill_bytes`.
    pub fn flush_direct_write_prefer_sequential(
        &mut self,
        min_seq_bytes: usize,
        spill_bytes: usize,
    ) -> Result<()> {
        if self.pending_cache.is_empty() {
            return Ok(());
        }
        if !self.direct_write {
            return self.flush_available();
        }

        self.seq_cursor = self.written_ranges.contiguous_prefix();
        let mut seq_keys = Vec::new();
        let mut seq_bytes = 0usize;
        let mut cursor = self.written_ranges.advance_over_covered(self.seq_cursor);
        for (&off, buf) in &self.pending_cache {
            if off < cursor {
                seq_keys.push(off);
                seq_bytes += buf.len();
                let end = off + buf.len() as u64;
                if end > cursor {
                    cursor = self.written_ranges.advance_over_covered(end);
                }
            } else if off == cursor {
                seq_keys.push(off);
                seq_bytes += buf.len();
                cursor = self.written_ranges.advance_over_covered(off + buf.len() as u64);
            } else {
                break;
            }
        }

        let spill_limit = spill_bytes.min(self.cache_limit_bytes).max(4096);
        let remaining_after_seq = self.cached_bytes.saturating_sub(seq_bytes);

        if remaining_after_seq >= spill_limit {
            // Genuine large out-of-order arrival: spill all cached segments to their final offsets.
            let all_keys: Vec<u64> = self.pending_cache.keys().copied().collect();
            return self.flush_keys(all_keys);
        }

        if !seq_keys.is_empty() && (seq_bytes >= min_seq_bytes || self.cached_bytes >= spill_limit)
        {
            return self.flush_keys(seq_keys);
        }

        Ok(())
    }

    /// Flush every entry remaining in `pending_cache` to disk regardless of `direct_write`
    /// or `seq_cursor`, updating `written_ranges` and `seq_cursor` and draining the cache.
    pub fn flush_all(&mut self) -> Result<()> {
        if self.pending_cache.is_empty() {
            return Ok(());
        }
        let keys_to_flush: Vec<u64> = self.pending_cache.keys().copied().collect();
        self.flush_keys(keys_to_flush)
    }

    fn flush_keys(&mut self, keys_to_flush: Vec<u64>) -> Result<()> {
        if keys_to_flush.is_empty() {
            return Ok(());
        }

        if let Some(fault) = self.current_fault() {
            match fault {
                StorageFault::FailBeforeWrite => {
                    return Err(NzbError::Storage("Injected fault: FailBeforeWrite".into()));
                }
                StorageFault::DiskFullTemp => {
                    return Err(NzbError::DiskFull(
                        "Injected fault: temporary download disk full".into(),
                    ));
                }
                StorageFault::FailAfterWriteBeforeSync => {}
            }
        }

        // Ensure persistent file handle is open before draining pending_cache.
        self.ensure_open_file()?;

        // Group contiguous segments into vectored runs without copying or growing a large Vec.
        struct FlushRun {
            start: u64,
            end: u64,
            segs: Vec<(u64, Vec<u8>)>,
        }
        let mut runs: Vec<FlushRun> = Vec::new();
        for off in keys_to_flush {
            if let Some(buf) = self.pending_cache.remove(&off) {
                let end = off + buf.len() as u64;
                if let Some(last) = runs.last_mut() {
                    if last.end == off {
                        last.end = end;
                        last.segs.push((off, buf));
                        continue;
                    }
                }
                runs.push(FlushRun {
                    start: off,
                    end,
                    segs: vec![(off, buf)],
                });
            }
        }

        let mut flushed_bytes = 0usize;
        let mut run_iter = runs.into_iter();
        while let Some(FlushRun {
            start: run_start,
            end: run_end,
            segs: run_segs,
        }) = run_iter.next()
        {
            let run_bytes = (run_end - run_start) as usize;
            let write_res = {
                let file = self.open_file.as_mut().unwrap();
                (|| -> std::io::Result<()> {
                    file.seek(SeekFrom::Start(run_start))?;
                    if run_segs.len() == 1 {
                        file.write_all(&run_segs[0].1)?;
                    } else {
                        write_all_vectored(file, &run_segs)?;
                    }
                    Ok(())
                })()
            };

            if let Err(e) = write_res {
                // Restore this failed run and any remaining unattempted runs so callers can retry.
                for (seg_off, buf) in run_segs {
                    self.pending_cache.insert(seg_off, buf);
                }
                for rem in run_iter {
                    for (seg_off, buf) in rem.segs {
                        self.pending_cache.insert(seg_off, buf);
                    }
                }
                if flushed_bytes > 0 {
                    self.seq_cursor = self.written_ranges.contiguous_prefix();
                    self.cached_bytes = self.cached_bytes.saturating_sub(flushed_bytes);
                    self.metrics.record_cache_sub(flushed_bytes);
                }
                return Err(map_disk_err(e));
            }

            self.written_ranges.insert(run_start, run_end);
            self.metrics.record_write(run_bytes as u64);
            flushed_bytes += run_bytes;
            // Return each written segment buffer to the reusable article buffer pool.
            for (_, seg_buf) in run_segs {
                release_article_buf(seg_buf);
            }
        }

        self.seq_cursor = self.written_ranges.contiguous_prefix();
        self.cached_bytes = self.cached_bytes.saturating_sub(flushed_bytes);
        self.metrics.record_cache_sub(flushed_bytes);
        self.metrics.cache_flushes.fetch_add(1, Ordering::Relaxed);

        if self.current_fault() == Some(StorageFault::FailAfterWriteBeforeSync) {
            return Err(NzbError::Storage(
                "Injected fault: FailAfterWriteBeforeSync".into(),
            ));
        }

        if let Some(file) = self.open_file.as_mut() {
            file.flush().map_err(map_disk_err)?;
        }
        Ok(())
    }

    /// Flush everything and verify complete coverage and optional whole-file CRC32.
    pub fn finalize(&mut self) -> Result<FileFinalizeReport> {
        self.flush_all()?;

        let total_size = self
            .total_size
            .ok_or_else(|| NzbError::Integrity("Cannot finalize file with unknown total size".into()))?;

        if !self.written_ranges.is_complete(total_size) {
            let missing = self.written_ranges.missing_ranges(total_size);
            return Err(NzbError::Integrity(format!(
                "Incomplete file coverage on '{}': {} missing range(s)",
                self.path.display(),
                missing.len()
            )));
        }

        // Ensure exact file length on disk and release persistent file handle cleanly
        {
            let file = self.ensure_open_file()?;
            let actual_len = file.metadata()?.len();
            if actual_len != total_size {
                file.set_len(total_size)?;
            }
            file.flush()?;
        }
        self.open_file = None;

        // Verify whole-file CRC32 if declared in yEnc — combine per-segment CRC32s mathematically
        // with ZERO disk re-read whenever verified segments partition [0, total_size) cleanly!
        let computed_crc32 = if self.declared_file_crc32.is_some() {
            let crc = match self.try_combine_segment_crc32(total_size) {
                Some(combined) => combined,
                None => compute_file_crc32(&self.path, &self.metrics)?,
            };
            if let Some(expected) = self.declared_file_crc32 {
                if crc != expected {
                    return Err(NzbError::Integrity(format!(
                        "Whole-file CRC32 mismatch on '{}': expected {expected:08x}, got {crc:08x}",
                        self.path.display()
                    )));
                }
            }
            Some(crc)
        } else {
            None
        };

        Ok(FileFinalizeReport {
            path: self.path.clone(),
            total_size,
            computed_crc32,
            declared_crc32: self.declared_file_crc32,
        })
    }

    /// Reconcile persisted segment records against actual bytes on disk after crash/restart.
    /// Drops any segment whose on-disk data is missing or fails CRC32 verification.
    pub fn reconcile_from_disk(
        &mut self,
        total_size: Option<u64>,
        declared_crc32: Option<u32>,
        persisted_segments: Vec<VerifiedSegmentRecord>,
    ) -> Result<ReconcileReport> {
        self.reconcile_from_disk_with_par2(total_size, declared_crc32, persisted_segments, None)
    }

    /// Reconcile persisted segment records against actual bytes on disk after crash/restart while
    /// simultaneously computing PAR2 slice CRC32 fragments from the read bytes so delivery does
    /// not need a second pass over the same data.
    pub fn reconcile_from_disk_with_par2(
        &mut self,
        total_size: Option<u64>,
        declared_crc32: Option<u32>,
        persisted_segments: Vec<VerifiedSegmentRecord>,
        par2_spec: Option<&crate::par2::Par2FileSpec>,
    ) -> Result<ReconcileReport> {
        self.open_file = None;
        self.total_size = total_size;
        self.declared_file_crc32 = declared_crc32;
        self.written_ranges = RangeSet::new();
        self.verified_ranges = RangeSet::new();
        self.verified_segments.clear();

        let mut kept = Vec::new();
        let mut invalidated = Vec::new();
        let mut par2_fragments = Vec::new();

        if !self.path.exists() {
            for seg in persisted_segments {
                invalidated.push(seg.seg_number);
            }
            return Ok(ReconcileReport {
                kept_segments: kept,
                invalidated_segments: invalidated,
                par2_fragments,
            });
        }

        let mut file = File::open(&self.path)?;
        let file_len = file.metadata()?.len();
        let mut buf = Vec::new();

        for seg in persisted_segments {
            let end = seg.offset.saturating_add(seg.len);
            if end > file_len {
                invalidated.push(seg.seg_number);
                continue;
            }
            let seg_len = seg.len as usize;
            if buf.len() < seg_len {
                buf.resize(seg_len, 0);
            }
            if file.seek(SeekFrom::Start(seg.offset)).is_err()
                || file.read_exact(&mut buf[..seg_len]).is_err()
            {
                invalidated.push(seg.seg_number);
                continue;
            }
            self.metrics.record_read(seg.len);
            let actual_crc = crc32fast::hash(&buf[..seg_len]);
            if actual_crc != seg.crc32 {
                invalidated.push(seg.seg_number);
                continue;
            }
            if let (Some(spec), Some(ts)) = (par2_spec, total_size) {
                let frags = crate::par2::compute_par2_range_crc_fragments(
                    spec,
                    seg.offset,
                    &buf[..seg_len],
                    ts,
                    Some(actual_crc),
                );
                par2_fragments.extend(frags);
            }
            self.written_ranges.insert(seg.offset, end);
            self.verified_ranges.insert(seg.offset, end);
            kept.push(seg.seg_number);
            self.verified_segments.insert(seg.seg_number, seg);
        }

        self.seq_cursor = self.written_ranges.contiguous_prefix();

        Ok(ReconcileReport {
            kept_segments: kept,
            invalidated_segments: invalidated,
            par2_fragments,
        })
    }

    /// Combine verified segment CRC32s via GF(2) CRC32-combine so whole-file CRC32 verification
    /// requires ZERO disk re-reads when segments partition `[0, total_size)` contiguously.
    fn try_combine_segment_crc32(&self, total_size: u64) -> Option<u32> {
        let mut by_off: Vec<&VerifiedSegmentRecord> = self.verified_segments.values().collect();
        by_off.sort_by_key(|s| s.offset);
        let mut cursor = 0u64;
        let mut combined_crc = 0u32;
        for seg in by_off {
            if seg.offset != cursor {
                return None;
            }
            if cursor == 0 {
                combined_crc = seg.crc32;
            } else {
                combined_crc = crate::checksum::crc32_combine(combined_crc, seg.crc32, seg.len);
            }
            cursor += seg.len;
        }
        if cursor == total_size {
            Some(combined_crc)
        } else {
            None
        }
    }
}

/// Flushed on-disk byte-range checkpoint exported by `FileAssembler` for clean resume/restart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileResumeCheckpoint {
    pub ranges: Vec<(u64, u64)>,
    pub total_size: Option<u64>,
    pub declared_crc32: Option<u32>,
}

impl Drop for FileAssembler {
    fn drop(&mut self) {
        for (_, seg_buf) in std::mem::take(&mut self.pending_cache) {
            release_article_buf(seg_buf);
        }
        if self.cached_bytes > 0 {
            self.metrics.record_cache_sub(self.cached_bytes);
            self.cached_bytes = 0;
        }
    }
}

#[derive(Debug, Clone)]
pub struct FileFinalizeReport {
    pub path: PathBuf,
    pub total_size: u64,
    pub computed_crc32: Option<u32>,
    pub declared_crc32: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct ReconcileReport {
    pub kept_segments: Vec<u32>,
    pub invalidated_segments: Vec<u32>,
    pub par2_fragments: Vec<crate::par2::Par2SliceCrcFragment>,
}

pub fn compute_file_crc32(path: &Path, metrics: &StorageMetrics) -> Result<u32> {
    let mut file = File::open(path)?;
    let mut hasher = crc32fast::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        metrics.record_read(n as u64);
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize())
}

fn write_all_vectored(file: &mut File, segs: &[(u64, Vec<u8>)]) -> std::io::Result<()> {
    const MAX_IOV: usize = 64;
    let mut idx = 0usize;
    let mut seg_off = 0usize;

    while idx < segs.len() {
        let mut iovs = [IoSlice::new(&[]); MAX_IOV];
        let mut count = 0usize;
        let mut cur = idx;
        while cur < segs.len() && count < MAX_IOV {
            let data = segs[cur].1.as_slice();
            let slice = if cur == idx { &data[seg_off..] } else { data };
            if !slice.is_empty() {
                iovs[count] = IoSlice::new(slice);
                count += 1;
            }
            cur += 1;
        }
        if count == 0 {
            break;
        }

        let mut written = match file.write_vectored(&iovs[..count]) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "failed to write whole vectored buffer",
                ));
            }
            Ok(n) => n,
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };

        while written > 0 && idx < segs.len() {
            let rem = segs[idx].1.len() - seg_off;
            if written >= rem {
                written -= rem;
                idx += 1;
                seg_off = 0;
            } else {
                seg_off += written;
                written = 0;
            }
        }
    }

    Ok(())
}

fn map_disk_err(e: std::io::Error) -> NzbError {
    // Check ENOSPC (28 on Linux/macOS) or StorageFull
    if e.kind() == std::io::ErrorKind::StorageFull || e.raw_os_error() == Some(28) {
        NzbError::DiskFull(e.to_string())
    } else {
        NzbError::Io(e)
    }
}

/// Global cache & resource backpressure coordinator.
pub struct ResourceLimiter {
    pub metrics: Arc<StorageMetrics>,
    pub cache_limit_bytes: usize,
    pub max_inflight_articles: usize,
    pub inflight_articles: AtomicUsize,
    pub active_handles: Mutex<usize>,
    pub max_open_handles: usize,
}

impl ResourceLimiter {
    pub fn new(cache_limit_bytes: usize, max_inflight_articles: usize, max_open_handles: usize) -> Self {
        Self {
            metrics: Arc::new(StorageMetrics::default()),
            cache_limit_bytes,
            max_inflight_articles: max_inflight_articles.max(1),
            inflight_articles: AtomicUsize::new(0),
            active_handles: Mutex::new(0),
            max_open_handles: max_open_handles.max(4),
        }
    }

    pub fn should_apply_backpressure(&self) -> bool {
        self.metrics.current_cache_bytes.load(Ordering::Relaxed) >= self.cache_limit_bytes
            || self.inflight_articles.load(Ordering::Relaxed) >= self.max_inflight_articles
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_range_set_out_of_order_and_duplicates() {
        let mut rs = RangeSet::new();
        assert_eq!(rs.insert(700, 1500), 800);
        assert_eq!(rs.insert(1500, 2048), 548);
        assert!(!rs.is_complete(2048));
        assert_eq!(rs.missing_ranges(2048), vec![ByteRange { start: 0, end: 700 }]);
        // Duplicate insert is idempotent
        assert_eq!(rs.insert(700, 1500), 0);
        assert_eq!(rs.insert(0, 700), 700);
        assert!(rs.is_complete(2048));
        assert!(rs.missing_ranges(2048).is_empty());
    }

    #[test]
    fn test_direct_write_and_crash_reconcile() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("payload.bin");
        let metrics = Arc::new(StorageMetrics::default());

        let mut payload = Vec::with_capacity(2048);
        for _ in 0..8 {
            payload.extend(0u8..=255u8);
        }

        // Write part 3 and part 2 first (out of order)
        let mut asm = FileAssembler::new(path.clone(), true, 1024, metrics.clone());
        let p2 = payload[700..1500].to_vec();
        let p3 = payload[1500..2048].to_vec();
        assert!(asm.write_segment(3, 1500, p3.clone(), crc32fast::hash(&p3), 2048, Some(crc32fast::hash(&payload))).unwrap());
        assert!(asm.write_segment(2, 700, p2.clone(), crc32fast::hash(&p2), 2048, None).unwrap());
        asm.flush_available().unwrap();

        // Simulate crash before part 1 arrives; even though file length is 2048 (sparse), it is NOT complete
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 2048);
        assert!(asm.finalize().is_err());

        let persisted: Vec<VerifiedSegmentRecord> = asm.verified_segments().values().cloned().collect();
        drop(asm);

        // Restart and reconcile
        let mut asm2 = FileAssembler::new(path.clone(), true, 1024, metrics.clone());
        let rep = asm2.reconcile_from_disk(Some(2048), Some(crc32fast::hash(&payload)), persisted).unwrap();
        assert_eq!(rep.kept_segments, vec![2, 3]);
        assert!(rep.invalidated_segments.is_empty());

        // Write part 1 and finalize
        let p1 = payload[0..700].to_vec();
        assert!(asm2.write_segment(1, 0, p1.clone(), crc32fast::hash(&p1), 2048, None).unwrap());
        // Duplicate part 2 should be no-op
        assert!(!asm2.write_segment(2, 700, p2.clone(), crc32fast::hash(&p2), 2048, None).unwrap());

        let fin = asm2.finalize().unwrap();
        assert_eq!(fin.total_size, 2048);
        assert_eq!(std::fs::read(&path).unwrap(), payload);
    }

    #[test]
    fn test_sequential_mode_out_of_order_spill_and_finalize() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("ooo_seq.bin");
        let metrics = Arc::new(StorageMetrics::default());

        // 120 segments of 1024 bytes = 120 KiB total, with a 16 KiB cache limit so multiple spills occur.
        let seg_size = 1024usize;
        let num_segs = 120usize;
        let total = (seg_size * num_segs) as u64;
        let payload: Vec<u8> = (0..(seg_size * num_segs))
            .map(|i| ((i * 73 + 19) % 256) as u8)
            .collect();
        let whole_crc = crc32fast::hash(&payload);

        let mut asm = FileAssembler::new(path.clone(), false, 16 * 1024, metrics.clone());

        // Deliver segments 1..119 first while holding back segment 0, forcing multiple cache spills,
        // then deliver segment 0, then deliver segments 100..120 out of order.
        for idx in 1..100 {
            let off = (idx * seg_size) as u64;
            let chunk = payload[idx * seg_size..(idx + 1) * seg_size].to_vec();
            let crc = crc32fast::hash(&chunk);
            assert!(asm
                .write_segment((idx + 1) as u32, off, chunk, crc, total, None)
                .unwrap());
        }

        // Now deliver segment 0 (bridging the spilled range 1..100)
        let seg0 = payload[0..seg_size].to_vec();
        assert!(asm
            .write_segment(1, 0, seg0.clone(), crc32fast::hash(&seg0), total, None)
            .unwrap());

        // Deliver remaining segments 100..120 in reverse order so tail sits in cache until finalize
        for idx in (100..num_segs).rev() {
            let off = (idx * seg_size) as u64;
            let chunk = payload[idx * seg_size..(idx + 1) * seg_size].to_vec();
            let crc = crc32fast::hash(&chunk);
            let fcrc = if idx + 1 == num_segs {
                Some(whole_crc)
            } else {
                None
            };
            assert!(asm
                .write_segment((idx + 1) as u32, off, chunk, crc, total, fcrc)
                .unwrap());
        }

        let fin = asm.finalize().unwrap();
        assert_eq!(fin.total_size, total);
        assert_eq!(fin.computed_crc32, Some(whole_crc));
        assert_eq!(asm.cached_bytes(), 0);
        assert_eq!(std::fs::read(&path).unwrap(), payload);
    }

    #[test]
    fn test_vectored_flush_over_64_contiguous_segments() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("vectored.bin");
        let metrics = Arc::new(StorageMetrics::default());

        // 80 contiguous 1 KiB segments (exceeds MAX_IOV = 64) buffered in a 128 KiB cache
        let seg_size = 1024usize;
        let num_segs = 80usize;
        let total = (seg_size * num_segs) as u64;
        let payload: Vec<u8> = (0..(seg_size * num_segs))
            .map(|i| ((i * 29 + 7) % 256) as u8)
            .collect();
        let whole_crc = crc32fast::hash(&payload);

        let mut asm = FileAssembler::new(path.clone(), true, 128 * 1024, metrics.clone());
        for idx in 0..num_segs {
            let off = (idx * seg_size) as u64;
            let chunk = payload[idx * seg_size..(idx + 1) * seg_size].to_vec();
            let crc = crc32fast::hash(&chunk);
            let fcrc = if idx + 1 == num_segs {
                Some(whole_crc)
            } else {
                None
            };
            assert!(asm
                .write_segment((idx + 1) as u32, off, chunk, crc, total, fcrc)
                .unwrap());
        }
        assert_eq!(asm.cached_bytes(), seg_size * num_segs);

        let fin = asm.finalize().unwrap();
        assert_eq!(fin.total_size, total);
        assert_eq!(fin.computed_crc32, Some(whole_crc));
        assert_eq!(asm.cached_bytes(), 0);
        assert_eq!(std::fs::read(&path).unwrap(), payload);
    }

    #[test]
    fn test_preexisting_partial_file_preserved_and_resumed() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("partial.bin");
        let metrics = Arc::new(StorageMetrics::default());

        let payload: Vec<u8> = (0..4096).map(|i| ((i * 41 + 3) % 256) as u8).collect();
        let whole_crc = crc32fast::hash(&payload);

        // Pre-populate first 2048 bytes on disk as if from an earlier partial download
        std::fs::write(&path, &payload[..2048]).unwrap();

        let mut asm = FileAssembler::open_or_create(path.clone(), false, 4096, metrics.clone());
        asm.set_expected_meta(Some(4096), Some(whole_crc));
        asm.mark_preexisting_ranges(&[(0, 2048)]);

        // Write the remaining second half
        let tail = payload[2048..4096].to_vec();
        assert!(asm
            .write_segment(2, 2048, tail.clone(), crc32fast::hash(&tail), 4096, Some(whole_crc))
            .unwrap());

        let fin = asm.finalize().unwrap();
        assert_eq!(fin.total_size, 4096);
        assert_eq!(fin.computed_crc32, Some(whole_crc));
        assert_eq!(std::fs::read(&path).unwrap(), payload);
    }

    #[test]
    fn test_article_buf_pool_reuse_and_bounds() {
        // Clear any pre-existing pooled buffers from concurrent tests in this process,
        // using a test-only mutex so parallel pool tests cannot interleave.
        static POOL_TEST_LOCK: Mutex<()> = Mutex::new(());
        let _guard = POOL_TEST_LOCK.lock();
        ARTICLE_BUF_POOL.lock().clear();

        // Out-of-range buffers (< 64 KiB or > 2 MiB) are never pooled.
        release_article_buf(Vec::with_capacity(16 * 1024));
        release_article_buf(Vec::with_capacity(3 * 1024 * 1024));
        assert_eq!(ARTICLE_BUF_POOL.lock().len(), 0);

        // Exact reuse returns the same backing allocation, cleared.
        let mut buf = Vec::with_capacity(256 * 1024);
        buf.extend_from_slice(&[0xAB; 1024]);
        let ptr_before = buf.as_ptr();
        release_article_buf(buf);
        assert_eq!(ARTICLE_BUF_POOL.lock().len(), 1);

        let reused = acquire_article_buf(256 * 1024);
        assert!(reused.is_empty());
        assert!(reused.capacity() >= 256 * 1024);
        assert_eq!(reused.as_ptr(), ptr_before);
        assert_eq!(ARTICLE_BUF_POOL.lock().len(), 0);

        // Within-2x reuse grows and pops the largest qualifying buffer.
        release_article_buf(reused);
        let grown = acquire_article_buf(384 * 1024);
        assert!(grown.is_empty());
        assert!(grown.capacity() >= 384 * 1024);
        assert_eq!(ARTICLE_BUF_POOL.lock().len(), 0);
        drop(grown);

        // Pool capacity is strictly capped at ARTICLE_BUF_POOL_MAX_COUNT (24).
        for _ in 0..40 {
            release_article_buf(Vec::with_capacity(128 * 1024));
        }
        assert_eq!(ARTICLE_BUF_POOL.lock().len(), ARTICLE_BUF_POOL_MAX_COUNT);

        // Requests outside [64 KiB, 2 MiB] bypass the pool without draining it.
        let tiny = acquire_article_buf(1024);
        assert!(tiny.capacity() >= 1024 && tiny.capacity() < ARTICLE_BUF_MIN_CAP);
        assert_eq!(ARTICLE_BUF_POOL.lock().len(), ARTICLE_BUF_POOL_MAX_COUNT);

        // Clean up after test
        ARTICLE_BUF_POOL.lock().clear();
    }

    #[test]
    fn test_reconcile_with_par2_fragments_and_zero_reread_restore() {
        use crate::par2::{create_par2_set, load_par2_files, verify_par2_set, StreamingPar2Verifier};
        use tempfile::tempdir;

        let dir = tempdir().unwrap();
        let file_path = dir.path().join("payload.bin");
        let total = 7500usize;
        let data: Vec<u8> = (0..total).map(|i| ((i * 29 + 11) % 256) as u8).collect();
        std::fs::write(&file_path, &data).unwrap();

        let par2_paths = create_par2_set(
            std::slice::from_ref(&file_path),
            dir.path(),
            "reconcile_par2",
            3000,
            &[(0, 1)],
        )
        .unwrap();
        let sets = load_par2_files(&par2_paths).unwrap();
        let set = sets.values().next().unwrap();

        let mut sv = StreamingPar2Verifier::default();
        sv.register_set(set);
        let spec = sv.file_spec("payload.bin").unwrap();

        let persisted = vec![
            VerifiedSegmentRecord {
                seg_number: 1,
                offset: 0,
                len: 2000,
                crc32: crc32fast::hash(&data[0..2000]),
            },
            VerifiedSegmentRecord {
                seg_number: 2,
                offset: 2000,
                len: 2500,
                crc32: crc32fast::hash(&data[2000..4500]),
            },
        ];

        // 1. Reconcile reads persisted segments once and emits PAR2 slice fragments.
        let metrics = Arc::new(StorageMetrics::default());
        let mut asm = FileAssembler::new(file_path.clone(), true, 1024 * 1024, metrics.clone());
        let rep = asm
            .reconcile_from_disk_with_par2(
                Some(total as u64),
                Some(crc32fast::hash(&data)),
                persisted.clone(),
                Some(&spec),
            )
            .unwrap();
        assert_eq!(rep.kept_segments, vec![1, 2]);
        assert!(rep.invalidated_segments.is_empty());
        assert_eq!(metrics.total_bytes_read.load(Ordering::Relaxed), 4500);

        sv.record_slice_crc_fragments("payload.bin", &rep.par2_fragments);
        // Feed remaining tail segment as if downloaded post-restart
        let tail_frags = crate::par2::compute_par2_range_crc_fragments(
            &spec,
            4500,
            &data[4500..],
            total as u64,
            Some(crc32fast::hash(&data[4500..])),
        );
        sv.record_slice_crc_fragments("payload.bin", &tail_frags);

        let vrep = verify_par2_set(set, dir.path(), Some(&sv)).unwrap();
        assert!(!vrep.needs_repair);
        assert_eq!(vrep.valid_slices, 3);
        assert_eq!(vrep.disk_reread_bytes, 0);

        // 2. Restoring persisted segments cleanly lets finalize() verify whole-file CRC with 0 reads.
        let metrics2 = Arc::new(StorageMetrics::default());
        let mut asm2 = FileAssembler::new(file_path.clone(), true, 1024 * 1024, metrics2.clone());
        asm2.restore_verified_segments(persisted);
        asm2.set_expected_meta(Some(total as u64), Some(crc32fast::hash(&data)));
        asm2.write_segment(
            3,
            4500,
            data[4500..].to_vec(),
            crc32fast::hash(&data[4500..]),
            total as u64,
            Some(crc32fast::hash(&data)),
        )
        .unwrap();
        let fin = asm2.finalize().unwrap();
        assert_eq!(fin.computed_crc32, Some(crc32fast::hash(&data)));
        assert_eq!(metrics2.total_bytes_read.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn test_rangeset_matches_byte_oracle_across_overlaps_bridges_and_removals() {
        const CAP: usize = 512;
        let mut rs = RangeSet::new();
        let mut oracle = [false; CAP];

        // Seed 24 disjoint 4-byte islands so a single large insert exercises >16-interval overflow bridging
        for i in 0..24 {
            let s = i * 10 + 2;
            let e = s + 4;
            let added = rs.insert(s as u64, e as u64);
            let mut exp_added = 0u64;
            for slot in &mut oracle[s..e] {
                if !*slot {
                    *slot = true;
                    exp_added += 1;
                }
            }
            assert_eq!(added, exp_added);
        }

        let ops: &[(bool, usize, usize)] = &[
            (true, 6, 12),    // bridge two adjacent/overlapping islands
            (true, 0, 2),     // left-touching prepend
            (true, 7, 11),    // completely duplicate subset -> 0
            (true, 20, 225),  // bridge >16 disjoint islands at once
            (false, 45, 90),  // split middle of merged interval
            (false, 0, 15),   // trim left prefix across boundary
            (true, 40, 100),  // re-bridge removed hole
            (true, 0, CAP),   // cover full range
        ];

        for &(is_insert, s, e) in ops {
            if is_insert {
                let added = rs.insert(s as u64, e as u64);
                let mut exp_added = 0u64;
                for slot in &mut oracle[s..e] {
                    if !*slot {
                        *slot = true;
                        exp_added += 1;
                    }
                }
                assert_eq!(added, exp_added, "mismatch on insert({s}, {e})");
            } else {
                rs.remove_range(s as u64, e as u64);
                for slot in &mut oracle[s..e] {
                    *slot = false;
                }
            }
            let exp_cov = oracle.iter().filter(|&&b| b).count() as u64;
            assert_eq!(rs.covered_bytes(), exp_cov);
            for probe_s in (0..CAP).step_by(17) {
                let probe_e = (probe_s + 13).min(CAP);
                let exp_contains = oracle[probe_s..probe_e].iter().all(|&b| b);
                assert_eq!(rs.contains_range(probe_s as u64, probe_e as u64), exp_contains);
            }
        }
        assert!(rs.is_complete(CAP as u64));
    }
}
