use super::md5_lanes;
use super::packets::{Par2Set, Par2SliceChecksum};
use crate::error::{NzbError, Result};
use md5::{Digest, Md5};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

pub(super) const ZERO_PAD: [u8; 4096] = [0u8; 4096];

use crate::checksum::{crc32_combine, crc32_pad_zeros};

/// Compute padded PAR2 slice CRC32 (zero-padded to `slice_size` for the final partial slice)
/// with zero heap allocation.
pub fn compute_slice_crc32(data: &[u8], slice_size: usize) -> u32 {
    let crc = crc32fast::hash(data);
    if data.len() < slice_size {
        crc32_pad_zeros(crc, (slice_size - data.len()) as u64)
    } else {
        crc
    }
}

/// Compute padded PAR2 slice checksum (zero-padded to `slice_size` for the final partial slice)
/// with zero heap allocation.
pub(super) fn compute_slice_checksum(data: &[u8], slice_size: usize) -> Par2SliceChecksum {
    let crc32 = compute_slice_crc32(data, slice_size);
    let mut md5_hasher = Md5::new();
    md5_hasher.update(data);
    if data.len() < slice_size {
        let mut rem = slice_size - data.len();
        while rem > 0 {
            let n = rem.min(ZERO_PAD.len());
            md5_hasher.update(&ZERO_PAD[..n]);
            rem -= n;
        }
    }
    Par2SliceChecksum {
        md5: md5_hasher.finalize().into(),
        crc32,
    }
}

/// Standard IEEE 802.3 reversed CRC32 lookup table (polynomial `0xEDB88320`).
const CRC32_IEEE_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut j = 0;
        while j < 8 {
            if (c & 1) != 0 {
                c = 0xEDB8_8320 ^ (c >> 1);
            } else {
                c >>= 1;
            }
            j += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

/// O(1) per-byte rolling IEEE 802.3 CRC32 over a fixed window length `W`.
pub(super) struct RollingCrc32 {
    remove_table: [u32; 256],
    window_len: usize,
    crc: u32,
}

impl RollingCrc32 {
    pub(super) fn new(window_len: usize) -> Self {
        let mut remove_table = [0u32; 256];
        for (b, slot) in remove_table.iter_mut().enumerate() {
            let single = crc32fast::hash(&[b as u8]);
            *slot = crc32_combine(single, 0, window_len as u64);
        }
        Self {
            remove_table,
            window_len,
            crc: 0,
        }
    }

    #[inline]
    pub(super) fn reset(&mut self, initial_window: &[u8]) {
        debug_assert_eq!(initial_window.len(), self.window_len);
        self.crc = crc32fast::hash(initial_window);
    }

    #[inline(always)]
    pub(super) fn value(&self) -> u32 {
        self.crc
    }

    /// Slide the window right by one byte: evict `out_byte` from the left and ingest `in_byte` on the right.
    #[inline(always)]
    pub(super) fn roll(&mut self, out_byte: u8, in_byte: u8) -> u32 {
        let inv = !self.crc;
        let stepped = !((inv >> 8) ^ CRC32_IEEE_TABLE[((inv as u8) ^ in_byte) as usize]);
        self.crc = stepped ^ self.remove_table[out_byte as usize];
        self.crc
    }
}

/// 32 KiB L1d-resident 262,144-bit bloom/bitmap pre-filter for `RollingCrc32` sliding-window scans.
pub(super) type Crc32Bitmap = [u64; 4096];

#[inline(always)]
fn crc_bitmap_slot(crc: u32) -> (usize, u64) {
    let mixed = crc ^ (crc >> 18);
    (((mixed >> 6) & 4095) as usize, 1u64 << (mixed & 63))
}

#[inline(always)]
pub(super) fn crc_bitmap_set(bitmap: &mut Crc32Bitmap, crc: u32) {
    let (word, mask) = crc_bitmap_slot(crc);
    bitmap[word] |= mask;
}

#[inline(always)]
pub(super) fn crc_bitmap_contains(bitmap: &Crc32Bitmap, crc: u32) -> bool {
    let (word, mask) = crc_bitmap_slot(crc);
    (bitmap[word] & mask) != 0
}

/// Sanitize and resolve a PAR2 descriptor filename strictly inside `work_dir`.
///
/// - Normalizes Windows `\` separators to `/`.
/// - Preserves normal relative subdirectories (e.g. `sub/C.bin`) and filenames with
///   consecutive dots (e.g. `Show..S01E01.bin`, `Name...mkv`).
/// - Rewrites any `..` path component to `%2E%2E` (matching standard `par2cmdline`
///   sanitization), strips leading/trailing/redundant `/` and `.` components, and encodes
///   Windows drive colons (`C:` -> `C%3A`) so the resolved path can NEVER escape `work_dir`.
/// - Rejects only unrepresentable inputs (empty strings, NUL bytes, or paths with no
///   normal components remaining such as `"."` or `"/"`).
pub(super) fn safe_par2_target_path(work_dir: &Path, filename: &str) -> Result<PathBuf> {
    if filename.is_empty() || filename.contains('\0') {
        return Err(NzbError::Par2(format!(
            "Unsafe PAR2 filename rejected: {filename:?}"
        )));
    }
    let normalized = filename.replace('\\', "/");
    // Pure slash path (e.g. `/` or `///`) encodes to `%2F` inside `work_dir` (matching par2cmdline).
    if normalized.bytes().all(|b| b == b'/') {
        return Ok(work_dir.join("%2F"));
    }

    let mut clean_rel = PathBuf::new();
    for (idx, raw_seg) in normalized.split('/').enumerate() {
        if raw_seg.is_empty() || raw_seg == "." {
            continue;
        }
        let seg: std::borrow::Cow<'_, str> = if raw_seg == ".." {
            std::borrow::Cow::Borrowed("%2E%2E")
        } else if idx == 0 {
            let b = raw_seg.as_bytes();
            if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
                std::borrow::Cow::Owned(raw_seg.replacen(':', "%3A", 1))
            } else {
                std::borrow::Cow::Borrowed(raw_seg)
            }
        } else {
            std::borrow::Cow::Borrowed(raw_seg)
        };
        let mut comps = Path::new(seg.as_ref()).components();
        match (comps.next(), comps.next()) {
            (Some(std::path::Component::Normal(c)), None) => clean_rel.push(c),
            _ => {
                return Err(NzbError::Par2(format!(
                    "Unsafe PAR2 filename rejected: {filename:?}"
                )));
            }
        }
    }

    if clean_rel.as_os_str().is_empty() || !clean_rel.is_relative() {
        return Err(NzbError::Par2(format!(
            "Unsafe PAR2 filename rejected: {filename:?}"
        )));
    }

    Ok(work_dir.join(clean_rel))
}

/// Sibling staging temp file path for atomic PAR2 file reconstruction in the same directory
/// as `target_path` (ensuring atomic rename works on the same filesystem even for subdirectories).
pub(super) fn par2_temp_path_for_target(target_path: &Path, work_dir: &Path) -> PathBuf {
    let parent = target_path.parent().unwrap_or(work_dir);
    let leaf = target_path
        .file_name()
        .map(|n| n.to_string_lossy())
        .unwrap_or_else(|| std::borrow::Cow::Borrowed("file"));
    parent.join(format!("._nzbrush_par2_tmp_{leaf}"))
}

/// Atomically rename `src` to `dst`, creating `dst`'s parent directory if needed and performing
/// a 2-step rename via a sibling temp name when `src` and `dst` differ only by ASCII case
/// in the same directory (required on case-insensitive filesystems such as APFS).
pub(super) fn atomic_rename_file(src: &Path, dst: &Path, work_dir: &Path) -> Result<()> {
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let is_case_only_same_dir = src.parent() == dst.parent()
        && match (
            src.file_name().and_then(|s| s.to_str()),
            dst.file_name().and_then(|s| s.to_str()),
        ) {
            (Some(a), Some(b)) => a != b && a.eq_ignore_ascii_case(b),
            _ => false,
        };
    if is_case_only_same_dir {
        let mid = par2_temp_path_for_target(dst, work_dir);
        std::fs::rename(src, &mid)?;
        if let Err(e) = std::fs::rename(&mid, dst) {
            let _ = std::fs::rename(&mid, src);
            return Err(e.into());
        }
        return Ok(());
    }
    std::fs::rename(src, dst)?;
    Ok(())
}

/// RAII cleanup guard removing any unfinished sibling temp files on early error or cancellation.
pub(super) struct TempFileGuard {
    paths: Vec<PathBuf>,
}

impl TempFileGuard {
    pub(super) fn new() -> Self {
        Self { paths: Vec::new() }
    }

    pub(super) fn track(&mut self, path: PathBuf) {
        if !self.paths.contains(&path) {
            self.paths.push(path);
        }
    }

    pub(super) fn defuse(&mut self) {
        self.paths.clear();
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        for p in &self.paths {
            let _ = std::fs::remove_file(p);
        }
    }
}

// Repair streams always provide equally long stripes for all missing slices, including
// the zero padding of the final slice. Keep those streams in the same lanes until EOF.
pub(super) enum RepairMd5 {
    // Boxed: the lane state is ~300 bytes vs 24 for the tail variant.
    Multi(Box<md5_lanes::MultiMd5>),
    Tail(Vec<Md5>),
}

impl RepairMd5 {
    pub(super) fn new(count: usize) -> Self {
        if count >= 4 {
            Self::Multi(Box::new(md5_lanes::MultiMd5::new(count)))
        } else {
            Self::Tail((0..count).map(|_| Md5::new()).collect())
        }
    }

    pub(super) fn update(&mut self, stripes: &[&[u8]]) {
        match self {
            Self::Multi(h) => h.update(stripes),
            Self::Tail(h) => {
                for (state, data) in h.iter_mut().zip(stripes) {
                    state.update(data);
                }
            }
        }
    }

    pub(super) fn finish(self) -> Vec<[u8; 16]> {
        match self {
            Self::Multi(h) => h.finish(),
            Self::Tail(hashers) => hashers.into_iter().map(|h| h.finalize().into()).collect(),
        }
    }
}

/// Maximum per-worker multi-lane verification scratch buffer (4 MiB).
pub(super) const MAX_GROUP_SCRATCH_BYTES: usize = 4 * 1024 * 1024;

/// Verify `expected.len()` (<= `md5_lanes::MAX_LANES`) full, adjacent equal-sized slices with
/// multi-buffer MD5, without altering the last-slice zero padding rules.
pub(super) fn verify_slice_group(
    data: &[u8],
    size: usize,
    expected: &[Par2SliceChecksum],
) -> Vec<bool> {
    let g = expected.len();
    debug_assert!((1..=md5_lanes::MAX_LANES).contains(&g));
    let mut slices: [&[u8]; md5_lanes::MAX_LANES] = [&[]; md5_lanes::MAX_LANES];
    for (i, slot) in slices.iter_mut().take(g).enumerate() {
        *slot = &data[i * size..(i + 1) * size];
    }
    let md5 = md5_lanes::digest_many(&slices[..g]);
    slices[..g]
        .iter()
        .zip(expected)
        .zip(md5)
        .map(|((s, e), h)| h == e.md5 && crc32fast::hash(s) == e.crc32)
        .collect()
}

/// Natural SIMD multi-buffer MD5 lane width (16 on NEON/AVX2/AVX-512, 8 on SSE2).
#[inline]
pub(super) fn max_md5_group_width() -> usize {
    md5_lanes::group_width()
}

/// Contiguous sequential multi-buffer group width capped at 8 MiB scratch for single-pass
/// sequential extra-file verification where whole-file MD5 is updated alongside slice groups.
#[inline]
pub(super) fn sequential_slice_group_len(slice_size: usize) -> usize {
    md5_lanes::group_width().min((8 * 1024 * 1024) / slice_size.max(1))
}

/// Positioned file reader abstracting lock-free `pread` on Unix and `seek + read_exact` elsewhere.
pub(super) struct PositionedReader<'a> {
    #[cfg(unix)]
    file: &'a std::fs::File,
    #[cfg(not(unix))]
    file: &'a mut std::fs::File,
}

impl<'a> PositionedReader<'a> {
    #[cfg(unix)]
    #[inline]
    pub(super) fn new(file: &'a std::fs::File) -> Self {
        Self { file }
    }

    #[cfg(not(unix))]
    #[inline]
    pub(super) fn new(file: &'a mut std::fs::File) -> Self {
        Self { file }
    }

    #[inline]
    pub(super) fn read_exact_at(&mut self, offset: u64, dst: &mut [u8]) -> std::io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            self.file.read_exact_at(dst, offset)
        }
        #[cfg(not(unix))]
        {
            use std::io::{Read, Seek, SeekFrom};
            self.file.seek(SeekFrom::Start(offset))?;
            self.file.read_exact(dst)
        }
    }
}

/// Verify `expected.len()` (`4..=md5_lanes::MAX_LANES`) full, adjacent equal-sized slices starting
/// at `base_offset` using SIMD multi-lane MD5 + CRC32 while keeping `scratch` bounded to 4 MiB
/// regardless of `slice_size`.
///
/// Returns `(per_lane_valid, bytes_read, scratch_holds_contiguous_slices)`.
pub(super) fn verify_slice_group_at(
    reader: &mut PositionedReader<'_>,
    base_offset: u64,
    slice_size: usize,
    expected: &[Par2SliceChecksum],
    scratch: &mut Vec<u8>,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Result<(Vec<bool>, u64, bool)> {
    let g = expected.len();
    debug_assert!((1..=md5_lanes::MAX_LANES).contains(&g));
    let total_bytes = g * slice_size;
    if total_bytes <= MAX_GROUP_SCRATCH_BYTES {
        if scratch.len() < total_bytes {
            scratch.resize(total_bytes, 0);
        }
        reader.read_exact_at(base_offset, &mut scratch[..total_bytes])?;
        let res = verify_slice_group(&scratch[..total_bytes], slice_size, expected);
        return Ok((res, total_bytes as u64, true));
    }

    let chunk_cap = ((MAX_GROUP_SCRATCH_BYTES / g) & !63usize)
        .max(64 * 1024)
        .min(slice_size);
    let need_scratch = g * chunk_cap;
    if scratch.len() < need_scratch {
        scratch.resize(need_scratch, 0);
    }

    let mut multi_md5 = md5_lanes::MultiMd5::new(g);
    let mut crcs: [crc32fast::Hasher; md5_lanes::MAX_LANES] =
        std::array::from_fn(|_| crc32fast::Hasher::new());
    let mut chunk_off = 0usize;
    let mut bytes_read = 0u64;

    while chunk_off < slice_size {
        if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
            return Err(NzbError::Cancelled);
        }
        let step = (slice_size - chunk_off).min(chunk_cap);
        for (lane, crc) in crcs.iter_mut().take(g).enumerate() {
            let file_off = base_offset + (lane * slice_size + chunk_off) as u64;
            let dst = &mut scratch[lane * step..(lane + 1) * step];
            reader.read_exact_at(file_off, dst)?;
            bytes_read += step as u64;
            crc.update(dst);
        }
        let mut lane_slices: [&[u8]; md5_lanes::MAX_LANES] = [&[]; md5_lanes::MAX_LANES];
        for (lane, slot) in lane_slices.iter_mut().take(g).enumerate() {
            *slot = &scratch[lane * step..(lane + 1) * step];
        }
        multi_md5.update(&lane_slices[..g]);
        chunk_off += step;
    }

    let md5_digests = multi_md5.finish();
    let mut out = Vec::with_capacity(g);
    for lane in 0..g {
        let crc_ok = crcs[lane].clone().finalize() == expected[lane].crc32;
        out.push(md5_digests[lane] == expected[lane].md5 && crc_ok);
    }
    Ok((out, bytes_read, false))
}

use std::sync::Arc;

/// Immutable per-file PAR2 slice specification suitable for lock-free parallel verification.
#[derive(Debug, Clone)]
pub struct Par2FileSpec {
    pub set_id: [u8; 16],
    pub file_id: [u8; 16],
    pub length: u64,
    pub slice_size: u64,
    pub checksums: Vec<Par2SliceChecksum>,
}

/// Partial or complete CRC32 contribution of a downloaded segment to a single PAR2 slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Par2SliceCrcFragment {
    pub slice_idx: usize,
    /// Byte offset within the slice (`0..slice_data_len`).
    pub rel_start: usize,
    /// Number of bytes covered within the slice (`> 0`).
    pub rel_len: usize,
    /// Finalized IEEE CRC32 of `slice_bytes[rel_start .. rel_start + rel_len]`.
    pub crc32: u32,
}

/// Compute per-slice partial or complete IEEE CRC32 fragments for `[offset, offset + data.len())`.
///
/// When a fragment covers the entire segment and `segment_crc32` is provided, the precomputed
/// CRC32 is reused directly with zero extra hashing; only boundary pieces spanning a slice
/// boundary are hashed individually.
pub fn compute_par2_range_crc_fragments(
    spec: &Par2FileSpec,
    offset: u64,
    data: &[u8],
    total_size: u64,
    segment_crc32: Option<u32>,
) -> Vec<Par2SliceCrcFragment> {
    let slice_sz = spec.slice_size;
    if slice_sz == 0 || data.is_empty() || total_size != spec.length || spec.checksums.is_empty() {
        return Vec::new();
    }
    let raw_seg_end = offset.saturating_add(data.len() as u64);
    let seg_end = raw_seg_end.min(spec.length);
    if seg_end <= offset {
        return Vec::new();
    }
    let first = (offset / slice_sz) as usize;
    let last = (((seg_end - 1) / slice_sz) as usize).min(spec.checksums.len() - 1);
    if first > last {
        return Vec::new();
    }

    let mut out = Vec::with_capacity(last - first + 1);
    for s_idx in first..=last {
        let s_start = (s_idx as u64) * slice_sz;
        let s_end = s_start.saturating_add(slice_sz).min(spec.length);
        let ov_start = offset.max(s_start);
        let ov_end = seg_end.min(s_end);
        if ov_end <= ov_start {
            continue;
        }
        let rel_start = (ov_start - s_start) as usize;
        let rel_len = (ov_end - ov_start) as usize;
        let crc32 = if ov_start == offset && ov_end == raw_seg_end {
            segment_crc32.unwrap_or_else(|| crc32fast::hash(data))
        } else {
            let d0 = (ov_start - offset) as usize;
            crc32fast::hash(&data[d0..d0 + rel_len])
        };
        out.push(Par2SliceCrcFragment {
            slice_idx: s_idx,
            rel_start,
            rel_len,
            crc32,
        });
    }
    out
}

/// Lock-free verification of every complete PAR2 slice contained in `[offset, offset + data.len())`.
///
/// When `full_md5_verify` is `false` (CRC32-first quick mode):
/// - If a covered slice spans the entire `data` segment and `segment_crc32` is provided, its
///   precomputed CRC32 is reused directly (zero extra hashing, zero heap allocation), zero-padded
///   via GF(2) CRC32-combine for short final slices.
/// - Otherwise, only the slice CRC32 is computed with zero heap allocation.
/// - Slices matching `expected.crc32` are accepted without computing MD5; mismatches fail immediately.
///
/// When `full_md5_verify` is `true`, both MD5 and CRC32 are computed and must match.
pub fn verify_par2_range_fast(
    spec: &Par2FileSpec,
    offset: u64,
    data: &[u8],
    total_size: u64,
    segment_crc32: Option<u32>,
    full_md5_verify: bool,
) -> Vec<(usize, bool)> {
    let slice_size = spec.slice_size;
    if slice_size == 0 || data.is_empty() {
        return Vec::new();
    }
    let end = offset.saturating_add(data.len() as u64);
    let first_slice = (offset / slice_size) as usize;
    let last_slice = if end == 0 {
        0
    } else {
        ((end - 1) / slice_size) as usize
    };
    let slice_size_usize = slice_size as usize;
    let mut out = Vec::new();
    let mut next = first_slice;
    while next <= last_slice {
        let sidx = next;
        next += 1;
        if sidx >= spec.checksums.len() {
            break;
        }
        let s_start = (sidx as u64) * slice_size;
        let s_end = ((sidx as u64 + 1) * slice_size).min(total_size);
        if s_start >= s_end {
            break;
        }
        if s_start >= offset && s_end <= end {
            let rel_start = (s_start - offset) as usize;
            let rel_end = (s_end - offset) as usize;
            let slice_data = &data[rel_start..rel_end];
            let full_slices_here = (spec.checksums.len() - sidx)
                .min(((total_size - s_start) / slice_size).min(usize::MAX as u64) as usize)
                .min((data.len() - rel_start) / slice_size_usize);
            if full_md5_verify && full_slices_here >= 4 {
                let g = full_slices_here.min(md5_lanes::group_width());
                let group = verify_slice_group(
                    &data[rel_start..],
                    slice_size_usize,
                    &spec.checksums[sidx..sidx + g],
                );
                out.extend(group.into_iter().enumerate().map(|(i, ok)| (sidx + i, ok)));
                next += g - 1;
                continue;
            }
            let expected = spec.checksums[sidx];
            let ok = if !full_md5_verify {
                let actual_crc = if slice_data.len() == data.len() {
                    if let Some(pre_crc) = segment_crc32 {
                        if slice_data.len() < slice_size_usize {
                            crc32_pad_zeros(pre_crc, (slice_size_usize - slice_data.len()) as u64)
                        } else {
                            pre_crc
                        }
                    } else {
                        compute_slice_crc32(slice_data, slice_size_usize)
                    }
                } else {
                    compute_slice_crc32(slice_data, slice_size_usize)
                };
                actual_crc == expected.crc32
            } else {
                compute_slice_checksum(slice_data, slice_size_usize) == expected
            };
            out.push((sidx, ok));
        }
    }
    out
}

/// Lock-free computation of PAR2 slice checksums for every complete slice contained in `[offset, offset + data.len())`.
/// Uses CRC32-first quick verification by default; see [`verify_par2_range_fast`] for full options.
pub fn verify_par2_range(
    spec: &Par2FileSpec,
    offset: u64,
    data: &[u8],
    file_len: u64,
) -> Vec<(usize, bool)> {
    verify_par2_range_fast(spec, offset, data, file_len, None, false)
}

/// Persisted partial CRC32 runs for a single PAR2 slice: `(slice_idx, [(rel_start, rel_len, crc32)])`.
pub type SlicePartialCrcRuns = (usize, Vec<(usize, usize, u32)>);

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StreamingPar2Snapshot {
    /// Whether verified slice decisions in this snapshot used full MD5 + CRC32 verification.
    pub full_md5_verified: bool,
    /// Per-file verified slice outcomes: `(slice_idx, is_valid)`.
    pub verified: HashMap<String, Vec<(usize, bool)>>,
    /// Per-file in-progress partial slice CRC32 runs.
    pub partial_runs: HashMap<String, Vec<SlicePartialCrcRuns>>,
    /// Per-file slices marked uncombinable (must fall back to disk verification).
    pub uncombinable: HashMap<String, Vec<usize>>,
    /// Bound obfuscated job filenames mapped to hex PAR2 `file_id`.
    #[serde(default)]
    pub aliases: HashMap<String, String>,
}

impl StreamingPar2Snapshot {
    pub fn is_empty(&self) -> bool {
        self.verified.is_empty()
            && self.partial_runs.is_empty()
            && self.uncombinable.is_empty()
            && self.aliases.is_empty()
    }
}

#[derive(Debug)]
enum PartialSliceCrc {
    /// Sorted, strictly disjoint, non-adjacent `(rel_start, rel_len, crc32)` runs.
    Runs(Vec<(usize, usize, u32)>),
    /// Overlapping or conflicting fragments arrived; leave slice unverified for safe disk fallback.
    Uncombinable,
}

#[derive(Debug, Clone)]
struct RegisteredPar2File {
    canonical_name: String,
    hash_16k: [u8; 16],
    spec: Arc<Par2FileSpec>,
}

/// Streaming PAR2 verifier used during download to avoid post-download whole-file re-reads.
#[derive(Debug, Default)]
pub struct StreamingPar2Verifier {
    /// All registered PAR2 recovery-target descriptors keyed by unique 16-byte PAR2 `file_id`.
    specs_by_id: HashMap<[u8; 16], RegisteredPar2File>,
    /// Monotonic counter incremented whenever a new `file_id` descriptor is registered.
    registration_gen: u64,
    /// Unambiguous exact canonical `desc.filename -> spec` map.
    file_specs: HashMap<String, Arc<Par2FileSpec>>,
    /// Canonical filenames declared by >= 2 distinct `file_id`s across sets (must not match by name alone).
    ambiguous_names: HashSet<String>,
    /// Unambiguously bound obfuscated/renamed job filenames (`job_filename -> (file_id, spec)`).
    alias_specs: HashMap<String, ([u8; 16], Arc<Par2FileSpec>)>,
    /// Aliases restored from snapshot awaiting `register_set` (`job_filename -> file_id`).
    pending_aliases: HashMap<String, [u8; 16]>,
    /// Verified slices per filename: slice_index -> valid (bool)
    verified: HashMap<String, BTreeMap<usize, bool>>,
    /// Per-file partial slice CRC32 accumulators for multi-article / unaligned slices.
    partial_crcs: HashMap<String, HashMap<usize, PartialSliceCrc>>,
    /// Count of slices verified directly from in-memory download stream (0 disk rereads).
    pub streaming_verified_slices: usize,
}

impl StreamingPar2Verifier {
    #[cfg(test)]
    pub(super) fn has_no_partial_crcs(&self) -> bool {
        self.partial_crcs.is_empty()
    }

    pub fn register_set(&mut self, set: &Par2Set) {
        if set.slice_size == 0 {
            return;
        }
        for fid in &set.recovery_file_ids {
            let Some(desc) = set.files.get(fid) else {
                continue;
            };
            let csums = match set.checksums.get(fid) {
                Some(c) => c.clone(),
                None if desc.length == 0 => Vec::new(),
                None => continue,
            };
            let spec = if let Some(existing) = self.specs_by_id.get(fid) {
                Arc::clone(&existing.spec)
            } else {
                let s = Arc::new(Par2FileSpec {
                    set_id: set.set_id,
                    file_id: *fid,
                    length: desc.length,
                    slice_size: set.slice_size,
                    checksums: csums,
                });
                self.specs_by_id.insert(
                    *fid,
                    RegisteredPar2File {
                        canonical_name: desc.filename.clone(),
                        hash_16k: desc.hash_16k,
                        spec: Arc::clone(&s),
                    },
                );
                self.registration_gen = self.registration_gen.wrapping_add(1);
                s
            };

            if !self.ambiguous_names.contains(&desc.filename) {
                match self.file_specs.get(&desc.filename) {
                    Some(prev) if prev.file_id != *fid => {
                        self.file_specs.remove(&desc.filename);
                        self.ambiguous_names.insert(desc.filename.clone());
                    }
                    Some(_) => {}
                    None => {
                        self.file_specs
                            .insert(desc.filename.clone(), Arc::clone(&spec));
                    }
                }
            }

            let matched_pending: Vec<String> = self
                .pending_aliases
                .iter()
                .filter(|&(_, want_fid)| want_fid == fid)
                .map(|(alias, _)| alias.clone())
                .collect();
            for alias in matched_pending {
                self.pending_aliases.remove(&alias);
                self.alias_specs.insert(alias, (*fid, Arc::clone(&spec)));
            }
        }
    }

    pub fn has_file(&self, filename: &str) -> bool {
        self.file_spec(filename).is_some()
    }

    pub fn has_registered_specs(&self) -> bool {
        !self.specs_by_id.is_empty()
    }

    pub fn registration_generation(&self) -> u64 {
        self.registration_gen
    }

    pub fn has_file_progress(&self, filename: &str) -> bool {
        self.verified.contains_key(filename) || self.partial_crcs.contains_key(filename)
    }

    /// Return a cheap `Arc` handle to the immutable slice spec for lock-free worker-thread verification,
    /// returning `None` if `filename` is unknown or ambiguous across registered PAR2 sets.
    ///
    /// Note: Non-exact / subdirectory basenames are intentionally NOT matched by name alone here;
    /// non-exact filenames must confirm identity via `hash_16k` ([`Self::try_bind_by_prefix`] /
    /// [`Self::try_bind_by_digest_16k`]) before applying authoritative truncation or eviction.
    pub fn file_spec(&self, filename: &str) -> Option<Arc<Par2FileSpec>> {
        if let Some((_, spec)) = self.alias_specs.get(filename) {
            return Some(Arc::clone(spec));
        }
        if !self.ambiguous_names.contains(filename) {
            if let Some(spec) = self.file_specs.get(filename) {
                return Some(Arc::clone(spec));
            }
        }
        None
    }

    /// Compute the 16-byte MD5 of the first 16,384 bytes when `prefix.len() >= 16384`.
    pub fn compute_prefix_16k_md5(prefix: &[u8]) -> Option<[u8; 16]> {
        (prefix.len() >= 16384).then(|| Md5::digest(&prefix[..16384]).into())
    }

    /// Attempt to bind `filename` using a precomputed 16 KiB prefix MD5 (`0` I/O, `0` hashing).
    /// Binds only when strictly 1 registered descriptor with `length >= 16384` matches `digest_16k`.
    pub fn try_bind_by_digest_16k(
        &mut self,
        filename: &str,
        digest_16k: [u8; 16],
    ) -> Option<Arc<Par2FileSpec>> {
        if let Some(existing) = self.file_spec(filename) {
            return Some(existing);
        }
        if self.specs_by_id.is_empty() {
            return None;
        }
        let mut found: Option<([u8; 16], Arc<Par2FileSpec>)> = None;
        for (fid, reg) in &self.specs_by_id {
            if reg.spec.length >= 16384 && reg.hash_16k == digest_16k {
                if found.is_some() {
                    // Ambiguous: >= 2 distinct `file_id`s share this `hash_16k`.
                    return None;
                }
                let _ = &reg.canonical_name;
                found = Some((*fid, Arc::clone(&reg.spec)));
            }
        }
        let (fid, spec) = found?;
        self.alias_specs
            .insert(filename.to_string(), (fid, Arc::clone(&spec)));
        Some(spec)
    }

    /// Attempt to confirm and bind an obfuscated or ambiguous `filename` using the verified
    /// leading bytes starting at offset `0`.
    ///
    /// - For files of length `>= 16384`, requires `prefix.len() >= 16384` and matches `MD5(prefix[..16384])`
    ///   against `Par2FileDesc.hash_16k`.
    /// - For short files (`< 16384`), matches only when `exact_len_if_short` is provided and equals
    ///   both `prefix.len()` and `desc.length`.
    /// - If 0 or `>= 2` distinct `file_id`s match, leaves identity undetermined (`None`) so another
    ///   volume's boundary is never applied by mistake.
    pub fn try_bind_by_prefix(
        &mut self,
        filename: &str,
        prefix: &[u8],
        exact_len_if_short: Option<u64>,
    ) -> Option<Arc<Par2FileSpec>> {
        if let Some(existing) = self.file_spec(filename) {
            return Some(existing);
        }
        if self.specs_by_id.is_empty() {
            return None;
        }

        if prefix.len() >= 16384 {
            let digest: [u8; 16] = Md5::digest(&prefix[..16384]).into();
            return self.try_bind_by_digest_16k(filename, digest);
        }
        let exact_len = exact_len_if_short?;
        if exact_len >= 16384 || prefix.len() as u64 != exact_len {
            return None;
        }
        let digest: [u8; 16] = Md5::digest(prefix).into();
        let matched: Vec<([u8; 16], Arc<Par2FileSpec>)> = self
            .specs_by_id
            .iter()
            .filter(|&(_, reg)| reg.spec.length == exact_len && reg.hash_16k == digest)
            .map(|(fid, reg)| (*fid, Arc::clone(&reg.spec)))
            .collect();

        if matched.len() == 1 {
            let (fid, spec) = matched.into_iter().next().unwrap();
            let _ = &self.specs_by_id[&fid].canonical_name;
            self.alias_specs
                .insert(filename.to_string(), (fid, Arc::clone(&spec)));
            Some(spec)
        } else {
            None
        }
    }

    /// Invalidate any cached verified or partial slice state overlapping `[offset, offset + len)`.
    pub fn invalidate_byte_range(&mut self, filename: &str, offset: u64, len: u64) {
        if len == 0 {
            return;
        }
        let Some(spec) = self.file_spec(filename) else {
            return;
        };
        if spec.slice_size == 0 {
            return;
        }
        let first_slice = (offset / spec.slice_size) as usize;
        let last_end = offset.saturating_add(len).saturating_sub(1);
        let last_slice = (last_end / spec.slice_size) as usize;
        for sidx in first_slice..=last_slice {
            if self
                .verified
                .get_mut(filename)
                .and_then(|m| m.remove(&sidx))
                .is_some()
            {
                self.streaming_verified_slices = self.streaming_verified_slices.saturating_sub(1);
            }
            if let Some(partials) = self.partial_crcs.get_mut(filename) {
                partials.insert(sidx, PartialSliceCrc::Uncombinable);
            }
        }
    }

    /// Drop cached verified and partial slice state for a single file without discarding
    /// registered PAR2 sets or verification state for other files in the job.
    pub fn clear_file_state(&mut self, filename: &str) {
        if let Some(removed) = self.verified.remove(filename) {
            self.streaming_verified_slices =
                self.streaming_verified_slices.saturating_sub(removed.len());
        }
        self.partial_crcs.remove(filename);
    }

    /// Export all verified slice conclusions and in-progress partial CRC32 runs for clean-shutdown
    /// persistence across restarts.
    pub fn export_snapshot(&self, full_md5_verified: bool) -> StreamingPar2Snapshot {
        let mut verified = HashMap::new();
        for (fname, slices) in &self.verified {
            if !slices.is_empty() {
                verified.insert(
                    fname.clone(),
                    slices.iter().map(|(&idx, &ok)| (idx, ok)).collect(),
                );
            }
        }
        let mut partial_runs = HashMap::new();
        let mut uncombinable = HashMap::new();
        for (fname, partials) in &self.partial_crcs {
            let mut runs_vec = Vec::new();
            let mut uncomb_vec = Vec::new();
            for (&sidx, st) in partials {
                match st {
                    PartialSliceCrc::Runs(runs) if !runs.is_empty() => {
                        runs_vec.push((sidx, runs.clone()));
                    }
                    PartialSliceCrc::Runs(_) => {}
                    PartialSliceCrc::Uncombinable => uncomb_vec.push(sidx),
                }
            }
            if !runs_vec.is_empty() {
                partial_runs.insert(fname.clone(), runs_vec);
            }
            if !uncomb_vec.is_empty() {
                uncombinable.insert(fname.clone(), uncomb_vec);
            }
        }
        let mut aliases = HashMap::new();
        for (alias, (fid, _)) in &self.alias_specs {
            aliases.insert(alias.clone(), hex::encode(fid));
        }
        for (alias, fid) in &self.pending_aliases {
            aliases
                .entry(alias.clone())
                .or_insert_with(|| hex::encode(fid));
        }
        StreamingPar2Snapshot {
            full_md5_verified,
            verified,
            partial_runs,
            uncombinable,
            aliases,
        }
    }

    /// Restore verified slice conclusions and in-progress partial CRC32 runs from a clean-shutdown
    /// snapshot. Registered PAR2 file specs are preserved.
    pub fn restore_snapshot(&mut self, snap: &StreamingPar2Snapshot) {
        for (fname, slices) in &snap.verified {
            let entry = self.verified.entry(fname.clone()).or_default();
            for &(sidx, ok) in slices {
                if let std::collections::btree_map::Entry::Vacant(v) = entry.entry(sidx) {
                    v.insert(ok);
                    self.streaming_verified_slices += 1;
                }
            }
        }
        for (fname, partials) in &snap.partial_runs {
            let file_partials = self.partial_crcs.entry(fname.clone()).or_default();
            for (sidx, runs) in partials {
                if !runs.is_empty()
                    && !self
                        .verified
                        .get(fname)
                        .is_some_and(|m| m.contains_key(sidx))
                {
                    file_partials
                        .entry(*sidx)
                        .or_insert_with(|| PartialSliceCrc::Runs(runs.clone()));
                }
            }
        }
        for (fname, uncomb) in &snap.uncombinable {
            let file_partials = self.partial_crcs.entry(fname.clone()).or_default();
            for &sidx in uncomb {
                file_partials.insert(sidx, PartialSliceCrc::Uncombinable);
            }
        }
        for (alias, fid_hex) in &snap.aliases {
            if let Ok(bytes) = hex::decode(fid_hex) {
                if let Ok(fid) = <[u8; 16]>::try_from(bytes.as_slice()) {
                    if let Some(reg) = self.specs_by_id.get(&fid) {
                        self.alias_specs
                            .insert(alias.clone(), (fid, Arc::clone(&reg.spec)));
                    } else {
                        self.pending_aliases.insert(alias.clone(), fid);
                    }
                }
            }
        }
    }

    /// Record pre-computed slice verification results produced off-thread by [`verify_par2_range`].
    pub fn record_verified_slices(&mut self, filename: &str, results: &[(usize, bool)]) {
        if results.is_empty() {
            return;
        }
        let entry = self.verified.entry(filename.to_string()).or_default();
        for &(sidx, ok) in results {
            if let std::collections::btree_map::Entry::Vacant(v) = entry.entry(sidx) {
                v.insert(ok);
                self.streaming_verified_slices += 1;
            }
        }
    }

    /// Accumulate partial or complete per-slice CRC32 fragments produced by
    /// [`compute_par2_range_crc_fragments`], combining adjacent runs via GF(2) CRC32-combine
    /// as segments arrive in any order. Once a slice's full byte range is covered, its final
    /// (zero-padded if trailing) CRC32 is verified against the PAR2 slice checksum immediately.
    pub fn record_slice_crc_fragments(
        &mut self,
        filename: &str,
        fragments: &[Par2SliceCrcFragment],
    ) {
        if fragments.is_empty() {
            return;
        }
        let Some(spec) = self.file_spec(filename) else {
            return;
        };
        let slice_size = spec.slice_size;
        if slice_size == 0 || spec.length == 0 {
            return;
        }
        let slice_size_usize = slice_size as usize;

        for frag in fragments {
            if frag.rel_len == 0 || frag.slice_idx >= spec.checksums.len() {
                continue;
            }
            let s_start = (frag.slice_idx as u64).saturating_mul(slice_size);
            if s_start >= spec.length {
                continue;
            }
            let expected_data_len = ((spec.length - s_start) as usize).min(slice_size_usize);
            let Some(frag_end) = frag.rel_start.checked_add(frag.rel_len) else {
                continue;
            };
            if frag_end > expected_data_len {
                continue;
            }
            if self
                .verified
                .get(filename)
                .is_some_and(|m| m.contains_key(&frag.slice_idx))
            {
                continue;
            }

            // Fast path: single fragment covers the entire slice and no partial state exists.
            let has_partial = self
                .partial_crcs
                .get(filename)
                .is_some_and(|m| m.contains_key(&frag.slice_idx));
            if frag.rel_start == 0 && frag.rel_len == expected_data_len && !has_partial {
                let final_crc = if expected_data_len < slice_size_usize {
                    crc32_pad_zeros(frag.crc32, (slice_size_usize - expected_data_len) as u64)
                } else {
                    frag.crc32
                };
                let is_valid = final_crc == spec.checksums[frag.slice_idx].crc32;
                let entry = self.verified.entry(filename.to_string()).or_default();
                if let std::collections::btree_map::Entry::Vacant(v) = entry.entry(frag.slice_idx) {
                    v.insert(is_valid);
                    self.streaming_verified_slices += 1;
                }
                continue;
            }

            // General path: accumulate and merge disjoint runs via GF(2) CRC32-combine.
            let file_partials = self.partial_crcs.entry(filename.to_string()).or_default();
            let state = file_partials
                .entry(frag.slice_idx)
                .or_insert_with(|| PartialSliceCrc::Runs(Vec::new()));

            let mut mark_uncombinable = false;
            let mut completed_crc: Option<u32> = None;

            if let PartialSliceCrc::Runs(runs) = state {
                let pos = runs.partition_point(|&(s, _, _)| s < frag.rel_start);
                let mut duplicate_subset = false;

                if pos > 0 {
                    let (ps, pl, pc) = runs[pos - 1];
                    let pe = ps + pl;
                    if pe > frag.rel_start {
                        if ps <= frag.rel_start && frag_end <= pe {
                            if ps == frag.rel_start && pl == frag.rel_len && pc != frag.crc32 {
                                mark_uncombinable = true;
                            } else {
                                duplicate_subset = true;
                            }
                        } else {
                            mark_uncombinable = true;
                        }
                    }
                }
                if !mark_uncombinable && !duplicate_subset && pos < runs.len() {
                    let (ns, nl, nc) = runs[pos];
                    let ne = ns + nl;
                    if frag_end > ns {
                        if ns <= frag.rel_start && frag_end <= ne {
                            if ns == frag.rel_start && nl == frag.rel_len && nc != frag.crc32 {
                                mark_uncombinable = true;
                            } else {
                                duplicate_subset = true;
                            }
                        } else {
                            mark_uncombinable = true;
                        }
                    }
                }

                if !mark_uncombinable && !duplicate_subset {
                    runs.insert(pos, (frag.rel_start, frag.rel_len, frag.crc32));

                    if pos + 1 < runs.len() {
                        let (s1, l1, c1) = runs[pos];
                        let (s2, l2, c2) = runs[pos + 1];
                        if s1 + l1 == s2 {
                            runs[pos] = (s1, l1 + l2, crc32_combine(c1, c2, l2 as u64));
                            runs.remove(pos + 1);
                        }
                    }
                    if pos > 0 {
                        let (s1, l1, c1) = runs[pos - 1];
                        let (s2, l2, c2) = runs[pos];
                        if s1 + l1 == s2 {
                            runs[pos - 1] = (s1, l1 + l2, crc32_combine(c1, c2, l2 as u64));
                            runs.remove(pos);
                        }
                    }

                    if runs.len() == 1 && runs[0].0 == 0 && runs[0].1 == expected_data_len {
                        completed_crc = Some(runs[0].2);
                    }
                }
            }

            if mark_uncombinable {
                *state = PartialSliceCrc::Uncombinable;
            } else if let Some(combined_crc) = completed_crc {
                file_partials.remove(&frag.slice_idx);
                if file_partials.is_empty() {
                    self.partial_crcs.remove(filename);
                }
                let final_crc = if expected_data_len < slice_size_usize {
                    crc32_pad_zeros(combined_crc, (slice_size_usize - expected_data_len) as u64)
                } else {
                    combined_crc
                };
                let is_valid = final_crc == spec.checksums[frag.slice_idx].crc32;
                let entry = self.verified.entry(filename.to_string()).or_default();
                if let std::collections::btree_map::Entry::Vacant(v) = entry.entry(frag.slice_idx) {
                    v.insert(is_valid);
                    self.streaming_verified_slices += 1;
                }
            }
        }
    }

    /// Feed a full contiguous file buffer or aligned slices from download memory.
    /// Any complete PAR2 slice within `[offset, offset + data.len())` is verified immediately!
    pub fn feed_contiguous_range(
        &mut self,
        filename: &str,
        offset: u64,
        data: &[u8],
        file_len: u64,
    ) {
        self.feed_contiguous_range_with_mode(filename, offset, data, file_len, None, false);
    }

    /// Feed a contiguous range from download memory with explicit optional precomputed segment
    /// CRC32 and full-MD5 toggle.
    pub fn feed_contiguous_range_with_mode(
        &mut self,
        filename: &str,
        offset: u64,
        data: &[u8],
        file_len: u64,
        segment_crc32: Option<u32>,
        full_md5_verify: bool,
    ) {
        let Some(spec) = self.file_spec(filename) else {
            return;
        };
        let slice_size = spec.slice_size;
        if slice_size == 0 || data.is_empty() {
            return;
        }
        let end = offset.saturating_add(data.len() as u64);
        let first_slice = (offset / slice_size) as usize;
        let last_slice = if end == 0 {
            0
        } else {
            ((end - 1) / slice_size) as usize
        };
        let slice_size_usize = slice_size as usize;

        let entry = self.verified.entry(filename.to_string()).or_default();
        for sidx in first_slice..=last_slice {
            if sidx >= spec.checksums.len() || entry.contains_key(&sidx) {
                continue;
            }
            let s_start = (sidx as u64) * slice_size;
            let s_end = ((sidx as u64 + 1) * slice_size).min(file_len);
            if s_start >= s_end {
                break;
            }
            if s_start >= offset && s_end <= end {
                let rel_start = (s_start - offset) as usize;
                let rel_end = (s_end - offset) as usize;
                let slice_data = &data[rel_start..rel_end];
                let expected = spec.checksums[sidx];
                let ok = if !full_md5_verify {
                    let actual_crc = if slice_data.len() == data.len() {
                        if let Some(pre_crc) = segment_crc32 {
                            if slice_data.len() < slice_size_usize {
                                crc32_pad_zeros(
                                    pre_crc,
                                    (slice_size_usize - slice_data.len()) as u64,
                                )
                            } else {
                                pre_crc
                            }
                        } else {
                            compute_slice_crc32(slice_data, slice_size_usize)
                        }
                    } else {
                        compute_slice_crc32(slice_data, slice_size_usize)
                    };
                    actual_crc == expected.crc32
                } else {
                    compute_slice_checksum(slice_data, slice_size_usize) == expected
                };
                entry.insert(sidx, ok);
                self.streaming_verified_slices += 1;
            }
        }
    }

    pub fn get_cached_slice_status(&self, filename: &str) -> Option<&BTreeMap<usize, bool>> {
        self.verified.get(filename)
    }
}
