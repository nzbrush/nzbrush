use super::super::md5_lanes;
use super::super::packets::Par2SliceChecksum;
use md5::{Digest, Md5};

pub(in crate::par2) const ZERO_PAD: [u8; 4096] = [0u8; 4096];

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
pub(in crate::par2) fn compute_slice_checksum(data: &[u8], slice_size: usize) -> Par2SliceChecksum {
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
pub(in crate::par2) struct RollingCrc32 {
    remove_table: [u32; 256],
    window_len: usize,
    crc: u32,
}

impl RollingCrc32 {
    pub(in crate::par2) fn new(window_len: usize) -> Self {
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
    pub(in crate::par2) fn reset(&mut self, initial_window: &[u8]) {
        debug_assert_eq!(initial_window.len(), self.window_len);
        self.crc = crc32fast::hash(initial_window);
    }

    #[inline(always)]
    pub(in crate::par2) fn value(&self) -> u32 {
        self.crc
    }

    /// Slide the window right by one byte: evict `out_byte` from the left and ingest `in_byte` on the right.
    #[inline(always)]
    pub(in crate::par2) fn roll(&mut self, out_byte: u8, in_byte: u8) -> u32 {
        let inv = !self.crc;
        let stepped = !((inv >> 8) ^ CRC32_IEEE_TABLE[((inv as u8) ^ in_byte) as usize]);
        self.crc = stepped ^ self.remove_table[out_byte as usize];
        self.crc
    }
}

/// 32 KiB L1d-resident 262,144-bit bloom/bitmap pre-filter for `RollingCrc32` sliding-window scans.
pub(in crate::par2) type Crc32Bitmap = [u64; 4096];

#[inline(always)]
fn crc_bitmap_slot(crc: u32) -> (usize, u64) {
    let mixed = crc ^ (crc >> 18);
    (((mixed >> 6) & 4095) as usize, 1u64 << (mixed & 63))
}

#[inline(always)]
pub(in crate::par2) fn crc_bitmap_set(bitmap: &mut Crc32Bitmap, crc: u32) {
    let (word, mask) = crc_bitmap_slot(crc);
    bitmap[word] |= mask;
}

#[inline(always)]
pub(in crate::par2) fn crc_bitmap_contains(bitmap: &Crc32Bitmap, crc: u32) -> bool {
    let (word, mask) = crc_bitmap_slot(crc);
    (bitmap[word] & mask) != 0
}

// the zero padding of the final slice. Keep those streams in the same lanes until EOF.
pub(in crate::par2) enum RepairMd5 {
    // Boxed: the lane state is ~300 bytes vs 24 for the tail variant.
    Multi(Box<md5_lanes::MultiMd5>),
    Tail(Vec<Md5>),
}

impl RepairMd5 {
    pub(in crate::par2) fn new(count: usize) -> Self {
        if count >= 4 {
            Self::Multi(Box::new(md5_lanes::MultiMd5::new(count)))
        } else {
            Self::Tail((0..count).map(|_| Md5::new()).collect())
        }
    }

    pub(in crate::par2) fn update(&mut self, stripes: &[&[u8]]) {
        match self {
            Self::Multi(h) => h.update(stripes),
            Self::Tail(h) => {
                for (state, data) in h.iter_mut().zip(stripes) {
                    state.update(data);
                }
            }
        }
    }

    pub(in crate::par2) fn finish(self) -> Vec<[u8; 16]> {
        match self {
            Self::Multi(h) => h.finish(),
            Self::Tail(hashers) => hashers.into_iter().map(|h| h.finalize().into()).collect(),
        }
    }
}

/// Maximum per-worker multi-lane verification scratch buffer (4 MiB).
pub(in crate::par2) const MAX_GROUP_SCRATCH_BYTES: usize = 4 * 1024 * 1024;

/// Verify `expected.len()` (<= `md5_lanes::MAX_LANES`) full, adjacent equal-sized slices with
/// multi-buffer MD5, without altering the last-slice zero padding rules.
pub(in crate::par2) fn verify_slice_group(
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
pub(in crate::par2) fn max_md5_group_width() -> usize {
    md5_lanes::group_width()
}

/// Contiguous sequential multi-buffer group width capped at 8 MiB scratch for single-pass
/// sequential extra-file verification where whole-file MD5 is updated alongside slice groups.
#[inline]
pub(in crate::par2) fn sequential_slice_group_len(slice_size: usize) -> usize {
    md5_lanes::group_width().min((8 * 1024 * 1024) / slice_size.max(1))
}

use std::sync::OnceLock;

const _: () = assert!(ZERO_PAD.len() * 4 == 16384);

/// Cached MD5 digest of 16,384 all-zero bytes (`[0u8; 16384]`).
///
/// ISO 9660 images, UDF images, ext2/3/4 filesystems, sparse disk images, and files missing
/// segment 0 all start with 16 KiB+ of zeros and share this zero-entropy `hash_16k`. Never bind
/// non-exact filenames by `hash_16k` when the digest equals this value; post-processing Phase 2
/// safely matches obfuscated zero-prefixed files by their non-zero slices and whole-file MD5.
pub(in crate::par2) fn zero_16k_md5() -> [u8; 16] {
    static DIGEST: OnceLock<[u8; 16]> = OnceLock::new();
    *DIGEST.get_or_init(|| {
        let mut h = Md5::new();
        for _ in 0..4 {
            h.update(ZERO_PAD);
        }
        h.finalize().into()
    })
}

/// Returns `true` when `digest` equals the MD5 of `min(len, 16384)` all-zero bytes (including
/// the empty 0-byte digest when `len == 0`).
pub(in crate::par2) fn is_all_zero_md5(len: u64, digest: [u8; 16]) -> bool {
    if len >= 16384 {
        return digest == zero_16k_md5();
    }
    let mut h = Md5::new();
    let mut rem = len as usize;
    while rem > 0 {
        let n = rem.min(ZERO_PAD.len());
        h.update(&ZERO_PAD[..n]);
        rem -= n;
    }
    let zero_digest: [u8; 16] = h.finalize().into();
    digest == zero_digest
}

/// Returns `true` when two PAR2 file descriptors share a `hash_16k` in the same length regime
/// (`>= 16384` bytes matched by 16 KiB prefix digest, or `< 16384` bytes with equal length).
pub(super) fn hash_16k_collides(
    len_a: u64,
    hash_a: [u8; 16],
    len_b: u64,
    hash_b: [u8; 16],
) -> bool {
    if hash_a != hash_b {
        return false;
    }
    (len_a >= 16384 && len_b >= 16384) || (len_a < 16384 && len_a == len_b)
}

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

fn slice_index_bounds(offset: u64, end: u64, slice_size: u64) -> (usize, usize) {
    let first = (offset / slice_size) as usize;
    let last = if end == 0 {
        0
    } else {
        ((end - 1) / slice_size) as usize
    };
    (first, last)
}

fn compute_single_crc_fragment(
    spec: &Par2FileSpec,
    offset: u64,
    data: &[u8],
    raw_seg_end: u64,
    seg_end: u64,
    segment_crc32: Option<u32>,
    s_idx: usize,
) -> Option<Par2SliceCrcFragment> {
    let slice_sz = spec.slice_size;
    let s_start = (s_idx as u64) * slice_sz;
    let s_end = s_start.saturating_add(slice_sz).min(spec.length);
    let ov_start = offset.max(s_start);
    let ov_end = seg_end.min(s_end);
    if ov_end <= ov_start {
        return None;
    }
    let rel_start = (ov_start - s_start) as usize;
    let rel_len = (ov_end - ov_start) as usize;
    let crc32 = if ov_start == offset && ov_end == raw_seg_end {
        segment_crc32.unwrap_or_else(|| crc32fast::hash(data))
    } else {
        let d0 = (ov_start - offset) as usize;
        crc32fast::hash(&data[d0..d0 + rel_len])
    };
    Some(Par2SliceCrcFragment {
        slice_idx: s_idx,
        rel_start,
        rel_len,
        crc32,
    })
}

fn verify_single_range_slice(
    slice_data: &[u8],
    full_data_len: usize,
    slice_size_usize: usize,
    expected: Par2SliceChecksum,
    segment_crc32: Option<u32>,
    full_md5_verify: bool,
) -> bool {
    if full_md5_verify {
        return compute_slice_checksum(slice_data, slice_size_usize) == expected;
    }
    let actual_crc = if slice_data.len() == full_data_len {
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
    let (first, raw_last) = slice_index_bounds(offset, seg_end, slice_sz);
    let last = raw_last.min(spec.checksums.len() - 1);
    if first > last {
        return Vec::new();
    }

    let mut out = Vec::with_capacity(last - first + 1);
    for s_idx in first..=last {
        if let Some(frag) = compute_single_crc_fragment(
            spec,
            offset,
            data,
            raw_seg_end,
            seg_end,
            segment_crc32,
            s_idx,
        ) {
            out.push(frag);
        }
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
    let (first_slice, last_slice) = slice_index_bounds(offset, end, slice_size);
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
            let ok = verify_single_range_slice(
                slice_data,
                data.len(),
                slice_size_usize,
                spec.checksums[sidx],
                segment_crc32,
                full_md5_verify,
            );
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
