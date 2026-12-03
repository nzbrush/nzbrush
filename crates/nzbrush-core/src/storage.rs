use crate::error::{NzbError, Result};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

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

    /// Insert `[start, end)`, merging any overlapping or adjacent intervals.
    /// Returns the number of *newly* covered bytes (0 if completely duplicate).
    pub fn insert(&mut self, start: u64, end: u64) -> u64 {
        if end <= start {
            return 0;
        }
        let before = self.covered_bytes();
        let mut new_start = start;
        let mut new_end = end;

        // Collect all intervals that overlap or touch [start, end]
        let to_merge: Vec<(u64, u64)> = self
            .intervals
            .iter()
            .filter(|&(&s, &e)| e >= start && s <= end)
            .map(|(&s, &e)| (s, e))
            .collect();

        for (s, e) in to_merge {
            new_start = new_start.min(s);
            new_end = new_end.max(e);
            self.intervals.remove(&s);
        }

        self.intervals.insert(new_start, new_end);
        self.covered_bytes().saturating_sub(before)
    }

    pub fn remove_range(&mut self, start: u64, end: u64) {
        if end <= start {
            return;
        }
        let overlapping: Vec<(u64, u64)> = self
            .intervals
            .iter()
            .filter(|&(&s, &e)| e > start && s < end)
            .map(|(&s, &e)| (s, e))
            .collect();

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
        for (&s, &e) in &self.intervals {
            if s <= start && e >= end {
                return true;
            }
            if s > start {
                break;
            }
        }
        false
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

/// File assembly writer supporting Direct Write (sparse positional writes with contiguous coalescing)
/// and Article Cache with memory cap & backpressure.
pub struct FileAssembler {
    path: PathBuf,
    direct_write: bool,
    cache_limit_bytes: usize,
    total_size: Option<u64>,
    declared_file_crc32: Option<u32>,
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
    /// Optional fault injector for tests.
    fault: Option<StorageFault>,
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
            pending_cache: BTreeMap::new(),
            cached_bytes: 0,
            written_ranges: RangeSet::new(),
            verified_ranges: RangeSet::new(),
            verified_segments: BTreeMap::new(),
            seq_cursor: 0,
            fault: None,
            metrics,
        }
    }

    pub fn set_fault(&mut self, fault: Option<StorageFault>) {
        self.fault = fault;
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

    pub fn written_ranges(&self) -> &RangeSet {
        &self.written_ranges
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
        let end = offset
            .checked_add(len)
            .ok_or_else(|| NzbError::Integrity("Segment offset overflow".into()))?;
        if end > total_size {
            return Err(NzbError::Integrity(format!(
                "Segment range [{offset}, {end}) exceeds total file size {total_size}"
            )));
        }

        // Idempotent duplicate check
        if self.verified_segments.contains_key(&seg_number)
            || self.verified_ranges.contains_range(offset, end)
        {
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

    /// Flush cached ranges to disk, coalescing contiguous chunks into single write syscalls.
    pub fn flush_available(&mut self) -> Result<()> {
        if self.pending_cache.is_empty() {
            return Ok(());
        }

        if let Some(fault) = self.fault {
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

        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let mut file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&self.path)
            .map_err(map_disk_err)?;

        // Coalesce contiguous runs from pending_cache
        let mut runs: Vec<(u64, Vec<u8>)> = Vec::new();
        let keys_to_flush: Vec<u64> = if self.direct_write {
            self.pending_cache.keys().copied().collect()
        } else {
            // In sequential mode, flush contiguous chunks starting at seq_cursor;
            // if cache is full, fall back to flushing all available chunks at offset.
            let mut seq_keys = Vec::new();
            let mut cursor = self.seq_cursor;
            for (&off, buf) in &self.pending_cache {
                if off == cursor {
                    seq_keys.push(off);
                    cursor += buf.len() as u64;
                } else if off > cursor {
                    break;
                }
            }
            if seq_keys.is_empty() && self.cached_bytes >= self.cache_limit_bytes {
                self.pending_cache.keys().copied().collect()
            } else {
                seq_keys
            }
        };

        if keys_to_flush.is_empty() {
            return Ok(());
        }

        let mut flushed_bytes = 0usize;
        for off in keys_to_flush {
            if let Some(buf) = self.pending_cache.remove(&off) {
                flushed_bytes += buf.len();
                if let Some((last_off, last_buf)) = runs.last_mut() {
                    if *last_off + last_buf.len() as u64 == off {
                        last_buf.extend_from_slice(&buf);
                        continue;
                    }
                }
                runs.push((off, buf));
            }
        }

        for (off, buf) in runs {
            let write_res = (|| -> std::io::Result<()> {
                file.seek(SeekFrom::Start(off))?;
                file.write_all(&buf)?;
                Ok(())
            })();

            if let Err(e) = write_res {
                // Restore unflushed data into cache so caller can retry after disk space returns
                self.pending_cache.insert(off, buf);
                return Err(map_disk_err(e));
            }

            let end = off + buf.len() as u64;
            self.written_ranges.insert(off, end);
            if !self.direct_write && off == self.seq_cursor {
                self.seq_cursor = end;
            }
            self.metrics.record_write(buf.len() as u64);
        }

        self.cached_bytes = self.cached_bytes.saturating_sub(flushed_bytes);
        self.metrics.record_cache_sub(flushed_bytes);
        self.metrics.cache_flushes.fetch_add(1, Ordering::Relaxed);

        if self.fault == Some(StorageFault::FailAfterWriteBeforeSync) {
            return Err(NzbError::Storage(
                "Injected fault: FailAfterWriteBeforeSync".into(),
            ));
        }

        file.flush().map_err(map_disk_err)?;
        Ok(())
    }

    /// Flush everything and verify complete coverage and optional whole-file CRC32.
    pub fn finalize(&mut self) -> Result<FileFinalizeReport> {
        self.flush_available()?;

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

        // Ensure exact file length on disk
        let file = OpenOptions::new().read(true).write(true).open(&self.path)?;
        let actual_len = file.metadata()?.len();
        if actual_len != total_size {
            file.set_len(total_size)?;
        }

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
        self.total_size = total_size;
        self.declared_file_crc32 = declared_crc32;
        self.written_ranges = RangeSet::new();
        self.verified_ranges = RangeSet::new();
        self.verified_segments.clear();

        let mut kept = Vec::new();
        let mut invalidated = Vec::new();

        if !self.path.exists() {
            for seg in persisted_segments {
                invalidated.push(seg.seg_number);
            }
            return Ok(ReconcileReport {
                kept_segments: kept,
                invalidated_segments: invalidated,
            });
        }

        let mut file = File::open(&self.path)?;
        let file_len = file.metadata()?.len();

        for seg in persisted_segments {
            let end = seg.offset.saturating_add(seg.len);
            if end > file_len {
                invalidated.push(seg.seg_number);
                continue;
            }
            let mut buf = vec![0u8; seg.len as usize];
            if file.seek(SeekFrom::Start(seg.offset)).is_err() || file.read_exact(&mut buf).is_err() {
                invalidated.push(seg.seg_number);
                continue;
            }
            self.metrics.record_read(seg.len);
            let actual_crc = crc32fast::hash(&buf);
            if actual_crc != seg.crc32 {
                invalidated.push(seg.seg_number);
                continue;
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
                combined_crc = crc32_combine(combined_crc, seg.crc32, seg.len);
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

/// Mathematical GF(2) CRC32-combine (IEEE 802.3 polynomial 0xEDB88320):
/// Given `crc1 = crc32(A)` and `crc2 = crc32(B)` with `len2 = B.len()`, returns `crc32(A || B)`.
pub fn crc32_combine(mut crc1: u32, crc2: u32, mut len2: u64) -> u32 {
    if len2 == 0 {
        return crc1;
    }
    let mut odd = [0u32; 32];
    let mut even = [0u32; 32];
    odd[0] = 0xEDB8_8320;
    let mut row = 1u32;
    for item in odd.iter_mut().skip(1) {
        *item = row;
        row <<= 1;
    }
    gf2_matrix_square(&mut even, &odd);
    gf2_matrix_square(&mut odd, &even);

    loop {
        gf2_matrix_square(&mut even, &odd);
        if (len2 & 1) != 0 {
            crc1 = gf2_matrix_times(&even, crc1);
        }
        len2 >>= 1;
        if len2 == 0 {
            break;
        }
        gf2_matrix_square(&mut odd, &even);
        if (len2 & 1) != 0 {
            crc1 = gf2_matrix_times(&odd, crc1);
        }
        len2 >>= 1;
        if len2 == 0 {
            break;
        }
    }
    crc1 ^ crc2
}

fn gf2_matrix_times(mat: &[u32; 32], mut vec: u32) -> u32 {
    let mut sum = 0u32;
    let mut idx = 0usize;
    while vec != 0 {
        if (vec & 1) != 0 {
            sum ^= mat[idx];
        }
        vec >>= 1;
        idx += 1;
    }
    sum
}

fn gf2_matrix_square(square: &mut [u32; 32], mat: &[u32; 32]) {
    for n in 0..32 {
        square[n] = gf2_matrix_times(mat, mat[n]);
    }
}

impl Drop for FileAssembler {
    fn drop(&mut self) {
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
}
