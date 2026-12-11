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

    pub fn overlaps(&self, start: u64, end: u64) -> bool {
        if end <= start {
            return false;
        }
        if self
            .intervals
            .range(..=start)
            .next_back()
            .is_some_and(|(_, &e)| e > start)
        {
            return true;
        }
        self.intervals.range(start..end).next().is_some()
    }

    pub fn max_end(&self) -> u64 {
        self.intervals.values().next_back().copied().unwrap_or(0)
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
        let _ = self
            .current_cache_bytes
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |cur| {
                Some(cur.saturating_sub(delta))
            });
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
    /// Authoritative file length confirmed from a matching PAR2 File Description.
    authoritative_size: Option<u64>,
    /// First whole-file size hint seen in `=ybegin size=...` when no authoritative PAR2 size is known.
    tentative_yenc_size: Option<u64>,
    /// Diagnostic reason if yEnc segments reported conflicting `=ybegin size` values or
    /// `=ypart end > =ybegin size` while no authoritative PAR2 size is known.
    tentative_size_conflict: Option<String>,
    /// Diagnostic reason if two segments covered overlapping byte ranges with conflicting content.
    overlap_conflict: Option<String>,
    /// Whether yEnc segment headers exhibited size or CRC32 conflicts (`=ybegin size` mismatch,
    /// `end > size`, or conflicting `=yend crc32=` values).
    yenc_headers_conflicted: bool,
    /// Whether segments reported conflicting `=yend crc32=` whole-file CRC32 trailers.
    declared_file_crc_conflicted: bool,
    /// Whether any accepted segment lacked a per-part `=yend pcrc32=` (or single-part `crc32=`).
    has_unverified_part_crc: bool,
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

/// Maximum provisional segment end offset accepted before an authoritative PAR2 boundary is known.
const MAX_TENTATIVE_FILE_OFFSET: u64 = 1024 * 1024 * 1024 * 1024; // 1 TiB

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
            authoritative_size: None,
            tentative_yenc_size: None,
            tentative_size_conflict: None,
            overlap_conflict: None,
            yenc_headers_conflicted: false,
            declared_file_crc_conflicted: false,
            has_unverified_part_crc: false,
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
    /// Returns any conflicting overlapping segment numbers that were skipped so callers can
    /// invalidate/reconcile persisted state rather than leaving SQLite out of sync.
    pub fn restore_verified_segments(
        &mut self,
        persisted_segments: Vec<VerifiedSegmentRecord>,
    ) -> Vec<u32> {
        let mut skipped_conflicts = Vec::new();
        for seg in persisted_segments {
            if seg.len == 0 {
                continue;
            }
            let end = seg.offset.saturating_add(seg.len);
            if self.verified_ranges.overlaps(seg.offset, end)
                && !self
                    .verified_segments
                    .values()
                    .any(|s| s.offset == seg.offset && s.len == seg.len && s.crc32 == seg.crc32)
            {
                self.overlap_conflict = Some(format!(
                    "Conflicting overlapping persisted segment #{} at [{}, {end})",
                    seg.seg_number, seg.offset
                ));
                skipped_conflicts.push(seg.seg_number);
                continue;
            }
            self.written_ranges.insert(seg.offset, end);
            self.verified_ranges.insert(seg.offset, end);
            self.verified_segments.insert(seg.seg_number, seg);
        }
        self.seq_cursor = self.written_ranges.contiguous_prefix();
        skipped_conflicts
    }

    /// Release the persistent open file handle after flushing so on-disk metadata (`len`, `mtime`)
    /// is finalized before recording a clean-shutdown checkpoint.
    pub fn close_open_file(&mut self) {
        self.open_file = None;
    }

    /// Set expected file metadata (useful when resuming pre-existing partial files on disk).
    pub fn set_expected_meta(&mut self, total_size: Option<u64>, declared_file_crc32: Option<u32>) {
        if let Some(sz) = total_size {
            if self.authoritative_size.is_none() {
                self.total_size = Some(sz);
                self.tentative_yenc_size = Some(sz);
                let max_end = self.verified_ranges.max_end();
                if max_end > sz && self.tentative_size_conflict.is_none() {
                    self.yenc_headers_conflicted = true;
                    self.tentative_size_conflict = Some(format!(
                        "Persisted verified range end ({max_end}) exceeds declared yEnc file size {sz}"
                    ));
                }
            }
        }
        if let Some(crc) = declared_file_crc32 {
            self.declared_file_crc32 = Some(crc);
        }
    }

    pub fn authoritative_size(&self) -> Option<u64> {
        self.authoritative_size
    }

    pub fn has_tentative_size_conflict(&self) -> bool {
        self.authoritative_size.is_none() && self.tentative_size_conflict.is_some()
    }

    pub fn tentative_size_conflict(&self) -> Option<&str> {
        if self.authoritative_size.is_some() {
            None
        } else {
            self.tentative_size_conflict.as_deref()
        }
    }

    pub fn overlap_conflict(&self) -> Option<&str> {
        self.overlap_conflict.as_deref()
    }

    /// Confirm or update the authoritative PAR2 file length, replacing any tentative yEnc size
    /// hint and re-validating all cached and flushed ranges against `authoritative_len`.
    pub fn apply_authoritative_size(
        &mut self,
        authoritative_len: u64,
    ) -> Result<AuthoritativeSizeReport> {
        if self
            .tentative_yenc_size
            .is_some_and(|hint| hint != authoritative_len)
        {
            self.yenc_headers_conflicted = true;
        }
        self.authoritative_size = Some(authoritative_len);
        self.total_size = Some(authoritative_len);
        self.tentative_size_conflict = None;

        // 1. Evict any cached chunks extending past `authoritative_len`.
        let bad_cache_offsets: Vec<u64> = self
            .pending_cache
            .iter()
            .filter(|&(&off, buf)| {
                off.checked_add(buf.len() as u64)
                    .is_none_or(|end| end > authoritative_len)
            })
            .map(|(&off, _)| off)
            .collect();
        for off in bad_cache_offsets {
            if let Some(buf) = self.pending_cache.remove(&off) {
                let blen = buf.len();
                self.cached_bytes = self.cached_bytes.saturating_sub(blen);
                self.metrics.record_cache_sub(blen);
                release_article_buf(buf);
            }
        }

        // 2. Evict any verified segment records extending past `authoritative_len`.
        let bad_seg_nums: Vec<u32> = self
            .verified_segments
            .iter()
            .filter(|&(_, rec)| {
                rec.offset
                    .checked_add(rec.len)
                    .is_none_or(|end| end > authoritative_len)
            })
            .map(|(&seg_num, _)| seg_num)
            .collect();

        let mut evicted_segments = Vec::with_capacity(bad_seg_nums.len());
        let mut evicted_bytes = 0u64;
        for seg_num in bad_seg_nums {
            if let Some(bad) = self.verified_segments.remove(&seg_num) {
                let bad_end = bad.offset.saturating_add(bad.len);
                self.written_ranges.remove_range(bad.offset, bad_end);
                self.verified_ranges.remove_range(bad.offset, bad_end);
                evicted_segments.push(seg_num);
                evicted_bytes = evicted_bytes.saturating_add(bad.len);
            }
        }
        if authoritative_len < u64::MAX {
            self.written_ranges
                .remove_range(authoritative_len, u64::MAX);
            self.verified_ranges
                .remove_range(authoritative_len, u64::MAX);
        }

        // Ensure surviving segments remain accurately represented in `verified_ranges` / `written_ranges`.
        let surviving_segments: Vec<VerifiedSegmentRecord> =
            self.verified_segments.values().cloned().collect();
        for seg in &surviving_segments {
            if seg.len == 0 {
                continue;
            }
            let end = seg.offset + seg.len;
            self.verified_ranges.insert(seg.offset, end);
            if !self.pending_cache.contains_key(&seg.offset) {
                self.written_ranges.insert(seg.offset, end);
            }
        }
        self.seq_cursor = self.written_ranges.contiguous_prefix();

        // 3. Truncate on-disk file if any previously flushed bytes extended past `authoritative_len`.
        if self.open_file.is_some() || self.path.is_file() {
            let file = self.ensure_open_file()?;
            if file.metadata()?.len() > authoritative_len {
                file.set_len(authoritative_len).map_err(map_disk_err)?;
                file.flush().map_err(map_disk_err)?;
            }
        }

        if !self.direct_write && !self.pending_cache.is_empty() {
            self.flush_available()?;
        }

        Ok(AuthoritativeSizeReport {
            evicted_segments,
            evicted_bytes,
            surviving_segments,
        })
    }

    /// Read up to `max_bytes` from the verified contiguous prefix `[0 .. min(contiguous_prefix, max_bytes))`,
    /// sourcing bytes from in-memory `pending_cache` first and falling back to on-disk ranges.
    pub fn read_verified_prefix(&mut self, max_bytes: usize) -> Result<Option<Vec<u8>>> {
        let avail = self.verified_ranges.contiguous_prefix();
        if avail == 0 || max_bytes == 0 {
            return Ok(None);
        }
        let want = (avail.min(max_bytes as u64)) as usize;
        self.read_verified_range(0, want).map(Some)
    }

    fn read_verified_range(&self, start: u64, len: usize) -> Result<Vec<u8>> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let end = start.saturating_add(len as u64);
        // Fast path: entire range sits inside a single in-memory `pending_cache` chunk.
        if let Some((&c_off, buf)) = self.pending_cache.range(..=start).next_back() {
            let c_end = c_off.saturating_add(buf.len() as u64);
            if c_end >= end {
                let rel = (start - c_off) as usize;
                return Ok(buf[rel..rel + len].to_vec());
            }
        }

        let mut out = vec![0u8; len];
        if self.written_ranges.overlaps(start, end) && self.path.is_file() {
            let mut f = File::open(&self.path)?;
            let disk_len = f.metadata()?.len();
            if start < disk_len {
                let to_read = ((disk_len - start) as usize).min(len);
                f.seek(SeekFrom::Start(start))?;
                let mut got = 0usize;
                while got < to_read {
                    let n = f.read(&mut out[got..to_read])?;
                    if n == 0 {
                        break;
                    }
                    got += n;
                }
                self.metrics.record_read(got as u64);
            }
        }

        // Overlay any un-flushed in-memory `pending_cache` chunks intersecting `[start, end)`.
        let first_key = self
            .pending_cache
            .range(..=start)
            .next_back()
            .map(|(&k, _)| k)
            .unwrap_or(start);
        for (&c_off, buf) in self.pending_cache.range(first_key..end) {
            let c_end = c_off.saturating_add(buf.len() as u64);
            let ov_s = start.max(c_off);
            let ov_e = end.min(c_end);
            if ov_e > ov_s {
                let dst0 = (ov_s - start) as usize;
                let src0 = (ov_s - c_off) as usize;
                let n = (ov_e - ov_s) as usize;
                out[dst0..dst0 + n].copy_from_slice(&buf[src0..src0 + n]);
            }
        }
        Ok(out)
    }

    /// Prepare in-memory PAR2 slice verification updates for all surviving segments that require
    /// zero disk I/O, and return any `(offset, len, seg_crc32)` ranges that must be read from disk
    /// off-thread (e.g. flushed segments straddling a slice boundary, or on-disk full-MD5 slices).
    pub fn prepare_backfill_par2(
        &self,
        spec: &crate::par2::Par2FileSpec,
        filename: &str,
        verifier: &mut crate::par2::StreamingPar2Verifier,
        full_md5_verify: bool,
    ) -> Vec<(u64, usize, Option<u32>)> {
        let mut disk_reads = Vec::new();
        if spec.slice_size == 0 || spec.length == 0 || self.verified_segments.is_empty() {
            return disk_reads;
        }
        if full_md5_verify {
            for sidx in 0..spec.checksums.len() {
                if verifier
                    .get_cached_slice_status_for_file(filename, &spec.file_id)
                    .is_some_and(|m| m.contains_key(&sidx))
                {
                    continue;
                }
                let s_start = (sidx as u64) * spec.slice_size;
                if s_start >= spec.length {
                    break;
                }
                let s_end = (s_start + spec.slice_size).min(spec.length);
                if !self.verified_ranges.contains_range(s_start, s_end) {
                    continue;
                }
                let len = (s_end - s_start) as usize;
                if let Some((&c_off, buf)) = self.pending_cache.range(..=s_start).next_back() {
                    if c_off.saturating_add(buf.len() as u64) >= s_end {
                        let rel = (s_start - c_off) as usize;
                        let hits = crate::par2::verify_par2_range_fast(
                            spec,
                            s_start,
                            &buf[rel..rel + len],
                            spec.length,
                            None,
                            true,
                        );
                        verifier.record_verified_slices(filename, &hits);
                        continue;
                    }
                }
                disk_reads.push((s_start, len, None));
            }
            return disk_reads;
        }

        let mut segs: Vec<(u64, u64, u32)> = self
            .verified_segments
            .values()
            .map(|s| (s.offset, s.len, s.crc32))
            .collect();
        segs.sort_by_key(|s| s.0);

        for (off, len, crc32) in segs {
            if len == 0 || off.checked_add(len).is_none_or(|e| e > spec.length) {
                continue;
            }
            if let Some(buf) = self.pending_cache.get(&off) {
                if buf.len() as u64 == len {
                    let frags = crate::par2::compute_par2_range_crc_fragments(
                        spec,
                        off,
                        buf,
                        spec.length,
                        Some(crc32),
                    );
                    verifier.record_slice_crc_fragments(filename, &frags);
                    continue;
                }
            }
            let first_slice = (off / spec.slice_size) as usize;
            let last_slice = ((off + len - 1) / spec.slice_size) as usize;
            if first_slice == last_slice {
                if first_slice < spec.checksums.len() {
                    let s_start = (first_slice as u64) * spec.slice_size;
                    let frag = crate::par2::Par2SliceCrcFragment {
                        slice_idx: first_slice,
                        rel_start: (off - s_start) as usize,
                        rel_len: len as usize,
                        crc32,
                    };
                    verifier.record_slice_crc_fragments(filename, std::slice::from_ref(&frag));
                }
                continue;
            }
            disk_reads.push((off, len as usize, Some(crc32)));
        }
        disk_reads
    }

    /// Backfill `StreamingPar2Verifier` slice verification state from all surviving verified
    /// segments currently held in cache or on disk (used when PAR2 arrives or binds late).
    pub fn backfill_streaming_par2(
        &mut self,
        spec: &crate::par2::Par2FileSpec,
        filename: &str,
        verifier: &mut crate::par2::StreamingPar2Verifier,
        full_md5_verify: bool,
    ) -> Result<()> {
        let disk_reads = self.prepare_backfill_par2(spec, filename, verifier, full_md5_verify);
        if disk_reads.is_empty() {
            return Ok(());
        }
        for (start, len, pre_crc) in disk_reads {
            let bytes = self.read_verified_range(start, len)?;
            if full_md5_verify {
                let hits = crate::par2::verify_par2_range_fast(
                    spec,
                    start,
                    &bytes,
                    spec.length,
                    pre_crc,
                    true,
                );
                verifier.record_verified_slices(filename, &hits);
            } else {
                let frags = crate::par2::compute_par2_range_crc_fragments(
                    spec,
                    start,
                    &bytes,
                    spec.length,
                    pre_crc,
                );
                verifier.record_slice_crc_fragments(filename, &frags);
            }
        }
        Ok(())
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

    pub fn contiguous_verified_prefix(&self) -> u64 {
        self.verified_ranges.contiguous_prefix()
    }

    /// If verified bytes cover `[0, len)` with zero gaps (`len > 0`), return `Some(len)`.
    pub fn contiguous_complete_len(&self) -> Option<u64> {
        let contig = self.verified_ranges.contiguous_prefix();
        (contig > 0 && contig == self.verified_ranges.max_end()).then_some(contig)
    }

    /// Returns `true` if flushed on-disk bytes cover `[0, expected_len)` completely with no tail excess.
    pub fn has_complete_written_coverage(&self, expected_len: u64) -> bool {
        self.written_ranges.is_complete(expected_len)
            && self.written_ranges.max_end() <= expected_len
    }

    /// Returns `true` if verified ranges (in cache or on disk) cover `[0, expected_len)` completely.
    pub fn has_complete_verified_coverage(&self, expected_len: u64) -> bool {
        self.verified_ranges.is_complete(expected_len)
            && self.verified_ranges.max_end() <= expected_len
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
            has_unverified_part_crc: self.has_unverified_part_crc,
            declared_file_crc_conflicted: self.declared_file_crc_conflicted,
        })
    }

    #[cfg(test)]
    pub(crate) fn verified_segments(&self) -> &BTreeMap<u32, VerifiedSegmentRecord> {
        &self.verified_segments
    }

    pub fn verified_segment_count(&self) -> usize {
        self.verified_segments.len()
    }

    pub fn max_verified_end(&self) -> u64 {
        self.verified_segments
            .values()
            .map(|s| s.offset.saturating_add(s.len))
            .max()
            .unwrap_or(0)
            .max(self.contiguous_verified_prefix())
    }

    pub fn cached_bytes(&self) -> usize {
        self.cached_bytes
    }

    pub fn has_unverified_part_crc(&self) -> bool {
        self.has_unverified_part_crc
    }

    pub fn declared_file_crc_conflicted(&self) -> bool {
        self.declared_file_crc_conflicted
    }

    /// Record that an accepted segment lacked a per-part `pcrc32=` (or single-part `crc32=`)
    /// checksum in its `=yend` trailer, keeping whole-file `crc32=` enforcement active on finalize.
    pub fn mark_missing_part_crc(&mut self) {
        self.has_unverified_part_crc = true;
    }

    /// Record that segments reported conflicting whole-file `=yend crc32=` trailers.
    pub fn mark_declared_file_crc_conflicted(&mut self) {
        self.declared_file_crc_conflicted = true;
        self.yenc_headers_conflicted = true;
    }

    /// Restore persisted per-file CRC flags across restart/resume paths.
    pub fn restore_crc_flags(
        &mut self,
        has_unverified_part_crc: bool,
        declared_file_crc_conflicted: bool,
    ) {
        if has_unverified_part_crc {
            self.has_unverified_part_crc = true;
        }
        if declared_file_crc_conflicted {
            self.declared_file_crc_conflicted = true;
            self.yenc_headers_conflicted = true;
        }
    }

    /// Accept a verified decoded segment. Idempotent if the same segment/range was already verified
    /// with identical bounds and CRC32.
    /// Returns `true` if new bytes were accepted, `false` if exact idempotent duplicate.
    pub fn write_segment(
        &mut self,
        seg_number: u32,
        offset: u64,
        data: Vec<u8>,
        seg_crc32: u32,
        total_size: u64,
        declared_file_crc32: Option<u32>,
    ) -> Result<bool> {
        let len = data.len() as u64;
        let Some(end) = offset.checked_add(len) else {
            release_article_buf(data);
            return Err(NzbError::Integrity("Segment offset overflow".into()));
        };

        if end > total_size {
            self.yenc_headers_conflicted = true;
        }
        if let Some(prev_hint) = self.tentative_yenc_size {
            if prev_hint != total_size {
                self.yenc_headers_conflicted = true;
            }
        } else {
            self.tentative_yenc_size = Some(total_size);
        }

        if let Some(auth_len) = self.authoritative_size {
            self.total_size = Some(auth_len);
            if end > auth_len {
                release_article_buf(data);
                return Err(NzbError::Integrity(format!(
                    "Segment #{seg_number} range [{offset}, {end}) exceeds authoritative PAR2 file size {auth_len}"
                )));
            }
        } else {
            if end > MAX_TENTATIVE_FILE_OFFSET {
                release_article_buf(data);
                return Err(NzbError::Integrity(format!(
                    "Segment #{seg_number} range [{offset}, {end}) exceeds maximum tentative file offset"
                )));
            }
            let first_hint = self.tentative_yenc_size.unwrap_or(total_size);
            self.total_size = Some(first_hint);
            if first_hint != total_size && self.tentative_size_conflict.is_none() {
                self.tentative_size_conflict = Some(format!(
                    "Conflicting total file size across segments: {first_hint} vs {total_size}"
                ));
            }
            if (end > total_size || end > first_hint) && self.tentative_size_conflict.is_none() {
                let ref_sz = if end > total_size {
                    total_size
                } else {
                    first_hint
                };
                self.tentative_size_conflict = Some(format!(
                    "Segment #{seg_number} range [{offset}, {end}) exceeds declared yEnc file size {ref_sz}"
                ));
            }
        }

        if let Some(fcrc) = declared_file_crc32 {
            if let Some(prev_fcrc) = self.declared_file_crc32 {
                if prev_fcrc != fcrc {
                    self.yenc_headers_conflicted = true;
                    self.declared_file_crc_conflicted = true;
                }
            }
            self.declared_file_crc32 = Some(fcrc);
        }

        // Idempotent duplicate vs conflicting overlap check
        if let Some(existing) = self.verified_segments.get(&seg_number) {
            if existing.offset == offset && existing.len == len && existing.crc32 == seg_crc32 {
                release_article_buf(data);
                return Ok(false);
            }
            let msg = format!(
                "Conflicting duplicate segment #{seg_number}: existing [{}, {}) crc={:08x} vs [{offset}, {end}) crc={seg_crc32:08x}",
                existing.offset,
                existing.offset.saturating_add(existing.len),
                existing.crc32
            );
            self.overlap_conflict = Some(msg.clone());
            release_article_buf(data);
            return Err(NzbError::Integrity(msg));
        }

        if len > 0 && self.verified_ranges.overlaps(offset, end) {
            let exact_seg_match = self
                .verified_segments
                .values()
                .any(|s| s.offset == offset && s.len == len && s.crc32 == seg_crc32);
            if exact_seg_match {
                release_article_buf(data);
                return Ok(false);
            }
            let overlaps_known_seg = self.verified_segments.values().any(|s| {
                let s_end = s.offset.saturating_add(s.len);
                s.offset < end && offset < s_end
            });
            if !overlaps_known_seg && self.verified_ranges.contains_range(offset, end) {
                if let Ok(existing_bytes) = self.read_verified_range(offset, len as usize) {
                    if existing_bytes.len() as u64 == len
                        && crc32fast::hash(&existing_bytes) == seg_crc32
                    {
                        release_article_buf(data);
                        return Ok(false);
                    }
                }
            }
            let msg = format!(
                "Conflicting overlapping segment #{seg_number} at [{offset}, {end}) overlaps already-verified bytes"
            );
            self.overlap_conflict = Some(msg.clone());
            release_article_buf(data);
            return Err(NzbError::Integrity(msg));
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
                    cursor = self
                        .written_ranges
                        .advance_over_covered(off + buf.len() as u64);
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
                cursor = self
                    .written_ranges
                    .advance_over_covered(off + buf.len() as u64);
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

        if let Some(ref conflict) = self.overlap_conflict {
            return Err(NzbError::Integrity(conflict.clone()));
        }

        if self.authoritative_size.is_none() {
            if let Some(ref conflict) = self.tentative_size_conflict {
                return Err(NzbError::Integrity(conflict.clone()));
            }
        }

        let total_size = self.total_size.ok_or_else(|| {
            NzbError::Integrity("Cannot finalize file with unknown total size".into())
        })?;

        let max_written = self.written_ranges.max_end();
        if max_written > total_size {
            return Err(NzbError::Integrity(format!(
                "Written byte range end ({max_written}) exceeds expected file size ({total_size}) on '{}'",
                self.path.display()
            )));
        }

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
        // Matches SABnzbd / NZBGet behavior for buggy multi-part posters that write per-part
        // `crc32=` values or an incorrect whole-file `crc32=` trailer even though every part's
        // `pcrc32=` verified cleanly and `[0, total_size)` is 100% covered.
        // Whole-file `crc32=` remains strictly enforced for single-part files and for multi-part
        // files where any segment lacked `pcrc32=` (unless conflicted or superseded by PAR2).
        let is_multipart = self.verified_segments.len() > 1;
        let allow_whole_crc_reread = self.declared_file_crc32.is_some()
            && !self.declared_file_crc_conflicted
            && !(self.authoritative_size.is_some() && self.yenc_headers_conflicted);
        let computed_crc32 = match self.try_combine_segment_crc32(total_size) {
            Some(combined) => Some(combined),
            None if allow_whole_crc_reread => Some(compute_file_crc32(&self.path, &self.metrics)?),
            None => None,
        };
        let enforce_whole_crc =
            allow_whole_crc_reread && (!is_multipart || self.has_unverified_part_crc);
        if let (Some(expected), Some(crc)) = (self.declared_file_crc32, computed_crc32) {
            if crc != expected {
                if enforce_whole_crc {
                    return Err(NzbError::Integrity(format!(
                        "Whole-file CRC32 mismatch on '{}': expected {expected:08x}, got {crc:08x}",
                        self.path.display()
                    )));
                }
                tracing::warn!(
                    component = "storage",
                    path = %self.path.display(),
                    expected_crc32 = %format_args!("{expected:08x}"),
                    computed_crc32 = %format_args!("{crc:08x}"),
                    declared_file_crc_conflicted = self.declared_file_crc_conflicted,
                    yenc_headers_conflicted = self.yenc_headers_conflicted,
                    authoritative_size = ?self.authoritative_size,
                    is_multipart,
                    has_unverified_part_crc = self.has_unverified_part_crc,
                    "Ignoring mismatched/conflicted yEnc whole-file crc32= trailer; every part pcrc32= verified cleanly and coverage is complete"
                );
            }
        }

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
        let size_mismatch_with_par2 =
            par2_spec.is_some_and(|spec| total_size.is_some_and(|ts| ts != spec.length));
        self.open_file = None;
        self.tentative_yenc_size = total_size;
        self.tentative_size_conflict = None;
        self.overlap_conflict = None;
        if let Some(spec) = par2_spec {
            self.authoritative_size = Some(spec.length);
            self.total_size = Some(spec.length);
            if size_mismatch_with_par2 {
                self.yenc_headers_conflicted = true;
            }
        } else {
            self.authoritative_size = None;
            self.total_size = total_size;
        }
        self.declared_file_crc32 = declared_crc32;
        self.written_ranges = RangeSet::new();
        self.verified_ranges = RangeSet::new();
        self.verified_segments.clear();

        let mut kept = Vec::new();
        let mut invalidated = Vec::new();
        let mut invalidated_bytes = 0u64;
        let mut par2_fragments = Vec::new();

        if !self.path.exists() {
            self.has_unverified_part_crc = false;
            self.declared_file_crc_conflicted = false;
            self.yenc_headers_conflicted = size_mismatch_with_par2;
            for seg in persisted_segments {
                invalidated_bytes = invalidated_bytes.saturating_add(seg.len);
                invalidated.push(seg.seg_number);
            }
            return Ok(ReconcileReport {
                kept_segments: kept,
                invalidated_segments: invalidated,
                invalidated_bytes,
                par2_fragments,
            });
        }

        let mut file = File::open(&self.path)?;
        let file_len = file.metadata()?.len();
        let mut buf = Vec::new();

        for seg in persisted_segments {
            let Some(end) = seg.offset.checked_add(seg.len) else {
                invalidated_bytes = invalidated_bytes.saturating_add(seg.len);
                invalidated.push(seg.seg_number);
                continue;
            };
            if end > file_len || self.authoritative_size.is_some_and(|auth| end > auth) {
                invalidated_bytes = invalidated_bytes.saturating_add(seg.len);
                invalidated.push(seg.seg_number);
                continue;
            }
            if seg.len > 0 && self.verified_ranges.overlaps(seg.offset, end) {
                let exact_dup = self
                    .verified_segments
                    .values()
                    .any(|s| s.offset == seg.offset && s.len == seg.len && s.crc32 == seg.crc32);
                if !exact_dup {
                    invalidated_bytes = invalidated_bytes.saturating_add(seg.len);
                    invalidated.push(seg.seg_number);
                    continue;
                }
            }
            let seg_len = seg.len as usize;
            if buf.len() < seg_len {
                buf.resize(seg_len, 0);
            }
            if file.seek(SeekFrom::Start(seg.offset)).is_err()
                || file.read_exact(&mut buf[..seg_len]).is_err()
            {
                invalidated_bytes = invalidated_bytes.saturating_add(seg.len);
                invalidated.push(seg.seg_number);
                continue;
            }
            self.metrics.record_read(seg.len);
            let actual_crc = crc32fast::hash(&buf[..seg_len]);
            if actual_crc != seg.crc32 {
                invalidated_bytes = invalidated_bytes.saturating_add(seg.len);
                invalidated.push(seg.seg_number);
                continue;
            }
            if let Some(spec) = par2_spec {
                let frags = crate::par2::compute_par2_range_crc_fragments(
                    spec,
                    seg.offset,
                    &buf[..seg_len],
                    spec.length,
                    Some(actual_crc),
                );
                par2_fragments.extend(frags);
            }
            self.written_ranges.insert(seg.offset, end);
            self.verified_ranges.insert(seg.offset, end);
            kept.push(seg.seg_number);
            self.verified_segments.insert(seg.seg_number, seg);
        }
        drop(file);

        if let Some(auth_len) = self.authoritative_size {
            if file_len > auth_len {
                let f = self.ensure_open_file()?;
                f.set_len(auth_len).map_err(map_disk_err)?;
                f.flush().map_err(map_disk_err)?;
                self.open_file = None;
            }
        } else if let Some(ts) = total_size {
            let max_end = self.verified_ranges.max_end();
            if max_end > ts {
                self.yenc_headers_conflicted = true;
                self.tentative_size_conflict = Some(format!(
                    "Persisted verified range end ({max_end}) exceeds declared yEnc file size {ts}"
                ));
            }
        }

        if kept.is_empty() {
            self.has_unverified_part_crc = false;
            self.declared_file_crc_conflicted = false;
            self.yenc_headers_conflicted = size_mismatch_with_par2;
        }

        self.seq_cursor = self.written_ranges.contiguous_prefix();

        Ok(ReconcileReport {
            kept_segments: kept,
            invalidated_segments: invalidated,
            invalidated_bytes,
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
    pub has_unverified_part_crc: bool,
    pub declared_file_crc_conflicted: bool,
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

#[derive(Debug, Clone, Default)]
pub struct AuthoritativeSizeReport {
    pub evicted_segments: Vec<u32>,
    pub evicted_bytes: u64,
    pub surviving_segments: Vec<VerifiedSegmentRecord>,
}

#[derive(Debug, Clone)]
pub struct ReconcileReport {
    pub kept_segments: Vec<u32>,
    pub invalidated_segments: Vec<u32>,
    pub invalidated_bytes: u64,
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
    pub fn new(
        cache_limit_bytes: usize,
        max_inflight_articles: usize,
        max_open_handles: usize,
    ) -> Self {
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
mod tests;
