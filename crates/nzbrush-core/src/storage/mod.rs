mod decode_budget;
pub mod disk_space;
mod disk_writer;
mod fadvise;
mod io_profile;
mod pool;
mod prealloc;
mod range_set;
mod timings;
pub use timings::DiskWriteHistogram;

pub use decode_budget::{
    DecodeMemoryBudget, DecodeMemoryPermit, DecodePermitWaker, DecodeWaiterGuard,
};
pub use disk_writer::{
    register_path_write_delay, sha256_hex, DiskFinalizeResult, DiskOpOutcome, DiskWriteBatch,
    DiskWriteCommand, DiskWriteEvent, DiskWriteRun, DiskWriter, PathWriteDelayGuard,
    StagedFinalizePlan, WriterTimings,
};
pub use fadvise::{advise_dontneed_safe, advise_sequential, advise_willneed};
pub use io_profile::{
    detect_storage_io_profile, AdaptiveWriteLatencyMonitor, ResolvedStorageProfile,
    StorageProfileParams,
};
pub use pool::{
    acquire_article_buf, article_buf_pool_stats, clear_article_buf_pool, release_article_buf,
    release_article_bufs, trim_article_buf_pool, ArticleBufPoolStats,
};
#[cfg(test)]
use pool::{
    global_pool_buffered_count, ArticleBufPool, ARTICLE_BUF_MIN_CAP, ARTICLE_BUF_POOL_BUDGET_BYTES,
    BUCKET_CAPS, POOL_TEST_LOCK,
};
use prealloc::set_len_and_trim_prealloc;
pub use prealloc::try_preallocate_file;
pub use range_set::{ByteRange, RangeSet};

use crate::error::{NzbError, Result};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{IoSlice, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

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
        if delta == 0 {
            return;
        }
        let now = self
            .current_cache_bytes
            .fetch_add(delta, Ordering::Relaxed)
            .saturating_add(delta);
        self.peak_cache_bytes.fetch_max(now, Ordering::Relaxed);
    }

    pub fn record_cache_sub(&self, delta: usize) {
        if delta == 0 {
            return;
        }
        let _ = self
            .current_cache_bytes
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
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

const PREFIX_CACHE_BYTES: usize = 16 * 1024;

struct CachedSegment {
    data: Vec<u8>,
    record: VerifiedSegmentRecord,
    permit: Option<DecodeMemoryPermit>,
}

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
    /// Largest target size currently reserved via `try_preallocate_file` on `open_file` (avoids
    /// retrying unsupported-FS preallocation syscalls on every segment flush).
    preallocated_size: u64,
    /// Optional upper bound on unverified tentative yEnc `=ybegin size=` preallocation derived
    /// from NZB declared segment wire bytes (`None` when constructed standalone without NZB metadata).
    max_tentative_prealloc_bytes: Option<u64>,
    /// Buffered chunks awaiting flush: offset -> segment bytes + metadata.
    pending_cache: BTreeMap<u64, CachedSegment>,
    cached_bytes: usize,
    /// Leading `[0..min(16384, ...))` verified bytes retained in RAM so PAR2 `hash_16k` alias
    /// binding never blocks on disk or waits for an in-flight async `DiskWriter` batch.
    prefix_cache: Vec<u8>,
    prefix_cached_ranges: RangeSet,
    /// Ranges verified and durably written to disk.
    written_ranges: RangeSet,
    /// Ranges either durably written to disk or popped into an in-flight `DiskWriter` batch.
    dispatched_ranges: RangeSet,
    /// Ranges verified (either written to disk, queued to `DiskWriter`, or currently in cache).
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

/// Conservative fallback tentative preallocation cap (256 MiB) when `FileAssembler` is constructed
/// without [`FileAssembler::with_declared_wire_bytes`].
const FALLBACK_TENTATIVE_PREALLOC_CAP_BYTES: u64 = 256 * 1024 * 1024;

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
            preallocated_size: 0,
            max_tentative_prealloc_bytes: None,
            pending_cache: BTreeMap::new(),
            cached_bytes: 0,
            prefix_cache: Vec::new(),
            prefix_cached_ranges: RangeSet::new(),
            written_ranges: RangeSet::new(),
            dispatched_ranges: RangeSet::new(),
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
        self.dispatched_ranges.insert(offset, end);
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
            self.dispatched_ranges.insert(seg.offset, end);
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

    #[inline]
    fn record_prefix_bytes(&mut self, offset: u64, data: &[u8]) {
        if offset >= PREFIX_CACHE_BYTES as u64 || data.is_empty() {
            return;
        }
        let start = offset as usize;
        let end = start.saturating_add(data.len()).min(PREFIX_CACHE_BYTES);
        let copy_len = end - start;
        if self.prefix_cache.len() < end {
            self.prefix_cache.resize(end, 0);
        }
        self.prefix_cache[start..end].copy_from_slice(&data[..copy_len]);
        self.prefix_cached_ranges.insert(start as u64, end as u64);
    }

    /// Update the authoritative PAR2 file length and evict out-of-bounds cached/verified ranges
    /// purely in memory without performing synchronous disk open/truncate syscalls.
    pub fn apply_authoritative_size_in_memory(
        &mut self,
        authoritative_len: u64,
    ) -> AuthoritativeSizeReport {
        if self
            .tentative_yenc_size
            .is_some_and(|hint| hint != authoritative_len)
        {
            self.yenc_headers_conflicted = true;
        }
        self.authoritative_size = Some(authoritative_len);
        self.total_size = Some(authoritative_len);
        self.tentative_size_conflict = None;

        if authoritative_len < PREFIX_CACHE_BYTES as u64 {
            let cap = authoritative_len as usize;
            if self.prefix_cache.len() > cap {
                self.prefix_cache.truncate(cap);
            }
            self.prefix_cached_ranges
                .remove_range(authoritative_len, u64::MAX);
        }

        // 1. Evict any cached chunks extending past `authoritative_len`.
        let bad_cache_offsets: Vec<u64> = self
            .pending_cache
            .iter()
            .filter(|&(&off, seg)| {
                off.checked_add(seg.data.len() as u64)
                    .is_none_or(|end| end > authoritative_len)
            })
            .map(|(&off, _)| off)
            .collect();
        let mut evicted_unflushed_bytes = 0u64;
        let mut evicted_bufs = Vec::with_capacity(bad_cache_offsets.len());
        let mut evicted_permits = Vec::with_capacity(bad_cache_offsets.len());
        for off in bad_cache_offsets {
            if let Some(seg) = self.pending_cache.remove(&off) {
                let blen = seg.data.len();
                evicted_unflushed_bytes = evicted_unflushed_bytes.saturating_add(blen as u64);
                self.cached_bytes = self.cached_bytes.saturating_sub(blen);
                evicted_bufs.push(seg.data);
                if let Some(permit) = seg.permit {
                    evicted_permits.push(permit);
                }
            }
        }
        if evicted_unflushed_bytes > 0 {
            self.metrics
                .record_cache_sub(evicted_unflushed_bytes as usize);
        }
        release_article_bufs(evicted_bufs);
        drop(evicted_permits);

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

        // Snapshot prior written/dispatched status of surviving segments before removing ranges.
        let surviving_status: Vec<(VerifiedSegmentRecord, bool, bool)> = self
            .verified_segments
            .iter()
            .filter(|(num, _)| !bad_seg_nums.contains(num))
            .map(|(_, rec)| {
                let end = rec.offset.saturating_add(rec.len);
                let was_written =
                    rec.len > 0 && self.written_ranges.contains_range(rec.offset, end);
                let was_dispatched =
                    rec.len > 0 && self.dispatched_ranges.contains_range(rec.offset, end);
                (rec.clone(), was_written, was_dispatched)
            })
            .collect();

        let mut evicted_segments = Vec::with_capacity(bad_seg_nums.len());
        let mut evicted_bytes = 0u64;
        for seg_num in bad_seg_nums {
            if let Some(bad) = self.verified_segments.remove(&seg_num) {
                let bad_end = bad.offset.saturating_add(bad.len);
                self.written_ranges.remove_range(bad.offset, bad_end);
                self.dispatched_ranges.remove_range(bad.offset, bad_end);
                self.verified_ranges.remove_range(bad.offset, bad_end);
                evicted_segments.push(seg_num);
                evicted_bytes = evicted_bytes.saturating_add(bad.len);
            }
        }
        if authoritative_len < u64::MAX {
            self.written_ranges
                .remove_range(authoritative_len, u64::MAX);
            self.dispatched_ranges
                .remove_range(authoritative_len, u64::MAX);
            self.verified_ranges
                .remove_range(authoritative_len, u64::MAX);
        }

        // Ensure surviving segments remain accurately represented in range sets.
        let mut surviving_segments = Vec::with_capacity(surviving_status.len());
        for (seg, was_written, was_dispatched) in surviving_status {
            if seg.len > 0 {
                let end = seg.offset + seg.len;
                self.verified_ranges.insert(seg.offset, end);
                if was_dispatched || !self.pending_cache.contains_key(&seg.offset) {
                    self.dispatched_ranges.insert(seg.offset, end);
                }
                if was_written {
                    self.written_ranges.insert(seg.offset, end);
                }
            }
            surviving_segments.push(seg);
        }
        self.seq_cursor = self.written_ranges.contiguous_prefix();

        AuthoritativeSizeReport {
            evicted_segments,
            evicted_bytes,
            evicted_unflushed_bytes,
            surviving_segments,
        }
    }

    /// Confirm or update the authoritative PAR2 file length, replacing any tentative yEnc size
    /// hint and re-validating all cached and flushed ranges against `authoritative_len`.
    pub fn apply_authoritative_size(
        &mut self,
        authoritative_len: u64,
    ) -> Result<AuthoritativeSizeReport> {
        let rep = self.apply_authoritative_size_in_memory(authoritative_len);

        // 3. Truncate on-disk file if any previously flushed bytes extended past `authoritative_len`,
        //    reclaim any excess post-EOF `KEEP_SIZE` extents when `preallocated_size > authoritative_len`,
        //    and grow preallocation up to `authoritative_len` if already open/present on disk.
        if self.open_file.is_some() || self.path.is_file() {
            let prev_prealloc = self.preallocated_size;
            let trimmed_to = {
                let file = self.open_file_handle()?;
                let actual_len = file.metadata().map_err(map_disk_err)?.len();
                if actual_len > authoritative_len || prev_prealloc > authoritative_len {
                    let trim_to = actual_len.min(authoritative_len);
                    set_len_and_trim_prealloc(file, actual_len, trim_to, prev_prealloc)
                        .map_err(map_disk_err)?;
                    file.flush().map_err(map_disk_err)?;
                    Some(trim_to)
                } else {
                    None
                }
            };
            if let Some(trim_to) = trimmed_to {
                self.preallocated_size = trim_to;
            }
            let _ = self.ensure_open_file()?;
        }

        if !self.direct_write && !self.pending_cache.is_empty() {
            self.flush_available()?;
        }

        Ok(rep)
    }

    /// Return up to `max_bytes` of the verified contiguous prefix `[0 .. min(contiguous_prefix, max_bytes))`
    /// directly from the in-memory 16 KiB `prefix_cache` without allocating or performing disk I/O.
    /// Returns `None` only when `contiguous_prefix > 0` and the leading bytes are not resident in
    /// `prefix_cache` (e.g. after a cross-process clean-restart metadata restore before any read).
    pub fn cached_verified_prefix(&self, max_bytes: usize) -> Option<&[u8]> {
        let avail = self.verified_ranges.contiguous_prefix();
        let want = (avail.min(max_bytes as u64)) as usize;
        if want == 0 {
            return Some(&[]);
        }
        (want <= PREFIX_CACHE_BYTES
            && self.prefix_cached_ranges.contiguous_prefix() >= want as u64
            && self.prefix_cache.len() >= want)
            .then(|| &self.prefix_cache[..want])
    }

    /// Read up to `max_bytes` from the verified contiguous prefix `[0 .. min(contiguous_prefix, max_bytes))`,
    /// sourcing bytes from the in-memory 16 KiB prefix cache / `pending_cache` first without disk I/O.
    pub fn read_verified_prefix(&mut self, max_bytes: usize) -> Result<Option<Vec<u8>>> {
        let avail = self.verified_ranges.contiguous_prefix();
        if avail == 0 || max_bytes == 0 {
            return Ok(None);
        }
        let want = (avail.min(max_bytes as u64)) as usize;
        if want <= PREFIX_CACHE_BYTES
            && self.prefix_cached_ranges.contiguous_prefix() >= want as u64
        {
            return Ok(Some(self.prefix_cache[..want].to_vec()));
        }
        let bytes = self.read_verified_range(0, want)?;
        if want <= PREFIX_CACHE_BYTES {
            self.record_prefix_bytes(0, &bytes);
        }
        Ok(Some(bytes))
    }

    fn read_verified_range(&self, start: u64, len: usize) -> Result<Vec<u8>> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let end = start.saturating_add(len as u64);
        if end <= PREFIX_CACHE_BYTES as u64 && self.prefix_cached_ranges.contains_range(start, end)
        {
            return Ok(self.prefix_cache[start as usize..end as usize].to_vec());
        }
        // Fast path: entire range sits inside a single in-memory `pending_cache` chunk.
        if let Some((&c_off, seg)) = self.pending_cache.range(..=start).next_back() {
            let c_end = c_off.saturating_add(seg.data.len() as u64);
            if c_end >= end {
                let rel = (start - c_off) as usize;
                return Ok(seg.data[rel..rel + len].to_vec());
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
        for (&c_off, seg) in self.pending_cache.range(first_key..end) {
            let c_end = c_off.saturating_add(seg.data.len() as u64);
            let ov_s = start.max(c_off);
            let ov_e = end.min(c_end);
            if ov_e > ov_s {
                let dst0 = (ov_s - start) as usize;
                let src0 = (ov_s - c_off) as usize;
                let n = (ov_e - ov_s) as usize;
                out[dst0..dst0 + n].copy_from_slice(&seg.data[src0..src0 + n]);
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
                if let Some((&c_off, seg)) = self.pending_cache.range(..=s_start).next_back() {
                    if c_off.saturating_add(seg.data.len() as u64) >= s_end {
                        let rel = (s_start - c_off) as usize;
                        let hits = crate::par2::verify_par2_range_fast(
                            spec,
                            s_start,
                            &seg.data[rel..rel + len],
                            spec.length,
                            None,
                            true,
                        );
                        verifier.record_verified_slices_with_mode(filename, &hits, true);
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
            if let Some(seg) = self.pending_cache.get(&off) {
                if seg.data.len() as u64 == len {
                    let frags = crate::par2::compute_par2_range_crc_fragments(
                        spec,
                        off,
                        &seg.data,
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
                verifier.record_verified_slices_with_mode(filename, &hits, true);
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

    fn open_file_handle(&mut self) -> Result<&mut File> {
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

    pub fn preallocation_target(&self) -> Option<u64> {
        if let Some(auth) = self.authoritative_size {
            return Some(auth);
        }
        if self.yenc_headers_conflicted || self.tentative_size_conflict.is_some() {
            return None;
        }
        let tentative = self.total_size?;
        let cap = self
            .max_tentative_prealloc_bytes
            .unwrap_or(FALLBACK_TENTATIVE_PREALLOC_CAP_BYTES);
        (tentative <= cap).then_some(tentative)
    }

    fn ensure_open_file(&mut self) -> Result<&mut File> {
        self.open_file_handle()?;
        let target = self.preallocation_target();
        if let (Some(file), Some(target)) = (self.open_file.as_ref(), target) {
            if target > self.preallocated_size {
                try_preallocate_file(file, target);
                self.preallocated_size = target;
            }
        }
        Ok(self.open_file.as_mut().unwrap())
    }

    /// Bound tentative (pre-PAR2) physical extent preallocation using the NZB's declared total
    /// segment wire bytes (`<segment bytes="...">` sum), preventing corrupt or malicious
    /// `=ybegin size=` headers from preallocating up to 64 GiB of disk blocks.
    pub fn with_declared_wire_bytes(mut self, declared_wire_bytes: u64) -> Self {
        let cap = if declared_wire_bytes == 0 {
            0
        } else {
            declared_wire_bytes
                .saturating_add(declared_wire_bytes / 4)
                .saturating_add(256 * 1024)
        };
        self.max_tentative_prealloc_bytes = Some(cap);
        self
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

    pub fn direct_write(&self) -> bool {
        self.direct_write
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
            tentative_size_conflict: self.tentative_size_conflict.clone(),
            overlap_conflict: self.overlap_conflict.clone(),
            yenc_headers_conflicted: self.yenc_headers_conflicted,
        })
    }

    /// Alias for [`Self::resume_checkpoint`] exporting flushed resume state and conflict flags.
    pub fn export_resume_checkpoint(&self) -> Option<FileResumeCheckpoint> {
        self.resume_checkpoint()
    }

    /// Restore flushed on-disk ranges, expected size/CRC metadata, and persisted conflict flags
    /// from a [`FileResumeCheckpoint`].
    pub fn restore_from_checkpoint(&mut self, checkpoint: &FileResumeCheckpoint) {
        self.mark_preexisting_ranges(&checkpoint.ranges);
        self.set_expected_meta(checkpoint.total_size, checkpoint.declared_crc32);
        self.restore_crc_flags(
            checkpoint.has_unverified_part_crc,
            checkpoint.declared_file_crc_conflicted,
        );
        if self.authoritative_size.is_none() {
            if let Some(ref conflict) = checkpoint.tentative_size_conflict {
                if self.tentative_size_conflict.is_none() {
                    self.tentative_size_conflict = Some(conflict.clone());
                }
            }
        }
        if let Some(ref conflict) = checkpoint.overlap_conflict {
            if self.overlap_conflict.is_none() {
                self.overlap_conflict = Some(conflict.clone());
            }
        }
        if checkpoint.yenc_headers_conflicted {
            self.yenc_headers_conflicted = true;
        }
    }

    pub fn yenc_headers_conflicted(&self) -> bool {
        self.yenc_headers_conflicted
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

    /// Accept and validate a decoded segment purely in memory (populating `pending_cache` and
    /// the 16 KiB RAM prefix cache) without performing synchronous disk flushes.
    ///
    /// Used by the async download loop together with [`DiskWriter`].
    pub fn accept_segment_staged(
        &mut self,
        seg_number: u32,
        offset: u64,
        data: Vec<u8>,
        seg_crc32: u32,
        total_size: u64,
        declared_file_crc32: Option<u32>,
    ) -> Result<bool> {
        self.accept_segment_staged_with_permit(
            seg_number,
            offset,
            data,
            seg_crc32,
            total_size,
            declared_file_crc32,
            None,
        )
    }

    /// Accept and validate a decoded segment purely in memory alongside an optional RAII
    /// [`DecodeMemoryPermit`] that remains attached until the segment is written by [`DiskWriter`]
    /// or evicted/dropped.
    #[allow(clippy::too_many_arguments)]
    pub fn accept_segment_staged_with_permit(
        &mut self,
        seg_number: u32,
        offset: u64,
        data: Vec<u8>,
        seg_crc32: u32,
        total_size: u64,
        declared_file_crc32: Option<u32>,
        permit: Option<DecodeMemoryPermit>,
    ) -> Result<bool> {
        let len = data.len() as u64;
        let Some(end) = offset.checked_add(len) else {
            release_article_buf(data);
            drop(permit);
            return Err(NzbError::Integrity("Segment offset overflow".into()));
        };

        // Check idempotent duplicate / conflicting duplicate segment number and conflicting 0-byte
        // segments BEFORE mutating tentative size or whole-file CRC metadata so a rejected bogus
        // 0-byte segment cannot poison `tentative_size_conflict` or `declared_file_crc32`.
        if let Some(existing) = self.verified_segments.get(&seg_number) {
            if existing.offset == offset && existing.len == len && existing.crc32 == seg_crc32 {
                release_article_buf(data);
                drop(permit);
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
            drop(permit);
            return Err(NzbError::Integrity(msg));
        }

        if len == 0
            && (offset > 0
                || !self.verified_segments.is_empty()
                || self.verified_ranges.max_end() > 0
                || !self.pending_cache.is_empty()
                || self.authoritative_size.is_some_and(|a| a > 0))
        {
            release_article_buf(data);
            drop(permit);
            return Err(NzbError::Integrity(format!(
                "Conflicting 0-byte segment #{seg_number} at offset {offset} on non-empty file"
            )));
        }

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
            if total_size != auth_len {
                self.yenc_headers_conflicted = true;
            }
            self.total_size = Some(auth_len);
            if end > auth_len {
                release_article_buf(data);
                drop(permit);
                return Err(NzbError::Integrity(format!(
                    "Segment #{seg_number} range [{offset}, {end}) exceeds authoritative PAR2 file size {auth_len}"
                )));
            }
        } else {
            if end > MAX_TENTATIVE_FILE_OFFSET {
                release_article_buf(data);
                drop(permit);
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

        if len > 0 && self.verified_ranges.overlaps(offset, end) {
            let exact_seg_match = self
                .verified_segments
                .values()
                .any(|s| s.offset == offset && s.len == len && s.crc32 == seg_crc32);
            if exact_seg_match {
                release_article_buf(data);
                drop(permit);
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
                        drop(permit);
                        return Ok(false);
                    }
                }
            }
            let msg = format!(
                "Conflicting overlapping segment #{seg_number} at [{offset}, {end}) overlaps already-verified bytes"
            );
            self.overlap_conflict = Some(msg.clone());
            release_article_buf(data);
            drop(permit);
            return Err(NzbError::Integrity(msg));
        }

        let rec = VerifiedSegmentRecord {
            seg_number,
            offset,
            len,
            crc32: seg_crc32,
        };

        self.record_prefix_bytes(offset, &data);

        // Insert into article cache (defensively accounting for any replaced entry).
        let chunk_len = data.len();
        if let Some(prev) = self.pending_cache.insert(
            offset,
            CachedSegment {
                data,
                record: rec.clone(),
                permit,
            },
        ) {
            let prev_len = prev.data.len();
            self.cached_bytes = self.cached_bytes.saturating_sub(prev_len);
            self.metrics.record_cache_sub(prev_len);
            release_article_buf(prev.data);
            drop(prev.permit);
        }
        self.cached_bytes += chunk_len;
        self.metrics.record_cache_add(chunk_len);

        self.verified_ranges.insert(offset, end);
        self.verified_segments.insert(seg_number, rec);
        Ok(true)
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
        let accepted = self.accept_segment_staged(
            seg_number,
            offset,
            data,
            seg_crc32,
            total_size,
            declared_file_crc32,
        )?;
        if accepted && (self.cached_bytes >= self.cache_limit_bytes || !self.direct_write) {
            self.flush_available()?;
        }
        Ok(accepted)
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
            for (&off, seg) in &self.pending_cache {
                let blen = seg.data.len();
                if off < cursor {
                    seq_keys.push(off);
                    seq_bytes += blen;
                    let end = off + blen as u64;
                    if end > cursor {
                        cursor = self.written_ranges.advance_over_covered(end);
                    }
                } else if off == cursor {
                    seq_keys.push(off);
                    seq_bytes += blen;
                    cursor = self.written_ranges.advance_over_covered(off + blen as u64);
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
        for (&off, seg) in &self.pending_cache {
            let blen = seg.data.len();
            if off < cursor {
                seq_keys.push(off);
                seq_bytes += blen;
                let end = off + blen as u64;
                if end > cursor {
                    cursor = self.written_ranges.advance_over_covered(end);
                }
            } else if off == cursor {
                seq_keys.push(off);
                seq_bytes += blen;
                cursor = self.written_ranges.advance_over_covered(off + blen as u64);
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
            records: Vec<VerifiedSegmentRecord>,
            permits: Vec<Option<DecodeMemoryPermit>>,
        }
        let mut runs: Vec<FlushRun> = Vec::new();
        for off in keys_to_flush {
            if let Some(seg) = self.pending_cache.remove(&off) {
                let end = off + seg.data.len() as u64;
                if let Some(last) = runs.last_mut() {
                    if last.end == off {
                        last.end = end;
                        last.segs.push((off, seg.data));
                        last.records.push(seg.record);
                        last.permits.push(seg.permit);
                        continue;
                    }
                }
                runs.push(FlushRun {
                    start: off,
                    end,
                    segs: vec![(off, seg.data)],
                    records: vec![seg.record],
                    permits: vec![seg.permit],
                });
            }
        }

        let mut flushed_bytes = 0usize;
        let mut run_iter = runs.into_iter();
        while let Some(FlushRun {
            start: run_start,
            end: run_end,
            segs: run_segs,
            records: run_records,
            permits: run_permits,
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
                for (((seg_off, buf), record), permit) in
                    run_segs.into_iter().zip(run_records).zip(run_permits)
                {
                    if let Some(prev) = self.pending_cache.insert(
                        seg_off,
                        CachedSegment {
                            data: buf,
                            record,
                            permit,
                        },
                    ) {
                        let prev_len = prev.data.len();
                        self.cached_bytes = self.cached_bytes.saturating_sub(prev_len);
                        self.metrics.record_cache_sub(prev_len);
                        release_article_buf(prev.data);
                        drop(prev.permit);
                    }
                }
                for rem in run_iter {
                    for (((seg_off, buf), record), permit) in
                        rem.segs.into_iter().zip(rem.records).zip(rem.permits)
                    {
                        if let Some(prev) = self.pending_cache.insert(
                            seg_off,
                            CachedSegment {
                                data: buf,
                                record,
                                permit,
                            },
                        ) {
                            let prev_len = prev.data.len();
                            self.cached_bytes = self.cached_bytes.saturating_sub(prev_len);
                            self.metrics.record_cache_sub(prev_len);
                            release_article_buf(prev.data);
                            drop(prev.permit);
                        }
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
            self.dispatched_ranges.insert(run_start, run_end);
            self.metrics.record_write(run_bytes as u64);
            flushed_bytes += run_bytes;
            // Return all written segment buffers in this run to the reusable article buffer pool.
            release_article_bufs(run_segs.into_iter().map(|(_, seg_buf)| seg_buf));
            drop(run_permits);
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
        let plan = self.prepare_staged_finalize()?;

        // Ensure exact file length on disk, reclaim any excess post-EOF KEEP_SIZE extents,
        // and release persistent file handle cleanly.
        {
            let prev_prealloc = self.preallocated_size;
            let trimmed = {
                let file = self.ensure_open_file()?;
                let actual_len = file.metadata()?.len();
                let need_trim = actual_len != plan.total_size || prev_prealloc > plan.total_size;
                if need_trim {
                    set_len_and_trim_prealloc(file, actual_len, plan.total_size, prev_prealloc)?;
                }
                file.flush()?;
                need_trim
            };
            if trimmed {
                self.preallocated_size = plan.total_size;
            }
        }
        self.open_file = None;

        let disk_crc32 = if plan.need_disk_crc32 {
            Some(compute_file_crc32(&self.path, &self.metrics)?)
        } else {
            None
        };
        self.complete_staged_finalize(plan, disk_crc32)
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
        self.preallocated_size = 0;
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
        self.prefix_cache.clear();
        self.prefix_cached_ranges = RangeSet::new();
        self.written_ranges = RangeSet::new();
        self.dispatched_ranges = RangeSet::new();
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
            self.record_prefix_bytes(seg.offset, &buf[..seg_len]);
            self.written_ranges.insert(seg.offset, end);
            self.dispatched_ranges.insert(seg.offset, end);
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

        if let (Some(spec), Some(expected_crc)) = (par2_spec, self.declared_file_crc32) {
            if !self.yenc_headers_conflicted
                && file_len >= spec.length
                && self.written_ranges.is_complete(spec.length)
                && crate::par2::StreamingPar2Verifier::verify_all_slices_from_fragments(
                    spec,
                    &par2_fragments,
                )
            {
                let actual_crc = match self.try_combine_segment_crc32(spec.length) {
                    Some(c) => Some(c),
                    None if spec.length == 0 => Some(0),
                    None => compute_file_crc32(&self.path, &self.metrics).ok(),
                };
                if actual_crc.is_some_and(|crc| crc != expected_crc) {
                    self.yenc_headers_conflicted = true;
                }
            }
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileResumeCheckpoint {
    pub ranges: Vec<(u64, u64)>,
    pub total_size: Option<u64>,
    pub declared_crc32: Option<u32>,
    pub has_unverified_part_crc: bool,
    pub declared_file_crc_conflicted: bool,
    #[serde(default)]
    pub tentative_size_conflict: Option<String>,
    #[serde(default)]
    pub overlap_conflict: Option<String>,
    #[serde(default)]
    pub yenc_headers_conflicted: bool,
}

impl Drop for FileAssembler {
    fn drop(&mut self) {
        let mut permits = Vec::with_capacity(self.pending_cache.len());
        release_article_bufs(
            std::mem::take(&mut self.pending_cache)
                .into_values()
                .map(|seg| {
                    if let Some(permit) = seg.permit {
                        permits.push(permit);
                    }
                    seg.data
                }),
        );
        if self.cached_bytes > 0 {
            self.metrics.record_cache_sub(self.cached_bytes);
            self.cached_bytes = 0;
        }
        drop(permits);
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
    pub evicted_unflushed_bytes: u64,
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

pub(super) fn write_all_vectored(file: &mut File, segs: &[(u64, Vec<u8>)]) -> std::io::Result<()> {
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

pub(super) fn map_disk_err(e: std::io::Error) -> NzbError {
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
#[cfg(test)]
mod tests_disk_writer;
