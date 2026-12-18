mod history;
type Rar5Sink<'a> = dyn FnMut(&[u8]) -> Result<()> + 'a;
use super::crypto::is_cancelled;
use super::lz::{
    decompress_rar20_stream, BitSource, CanonHuff as HuffTable, MsbBitReader as BitReader,
    Rar20Decoder, Rar29Decoder,
};
use crate::error::{NzbError, Result};
use std::io::{Read, Write};
use std::sync::atomic::AtomicBool;

struct BitWriter {
    data: Vec<u8>,
    cur_byte: u8,
    bit_count: u8,
}

impl BitWriter {
    fn new() -> Self {
        Self {
            data: Vec::new(),
            cur_byte: 0,
            bit_count: 0,
        }
    }

    fn write_bits(&mut self, val: u32, n: usize) {
        for i in (0..n).rev() {
            let bit = ((val >> i) & 1) as u8;
            self.cur_byte = (self.cur_byte << 1) | bit;
            self.bit_count += 1;
            if self.bit_count == 8 {
                self.data.push(self.cur_byte);
                self.cur_byte = 0;
                self.bit_count = 0;
            }
        }
    }

    fn finish(mut self) -> (Vec<u8>, u8) {
        let used_last_bits = if self.bit_count == 0 {
            8
        } else {
            let rem = self.bit_count;
            self.cur_byte <<= 8 - rem;
            self.data.push(self.cur_byte);
            rem
        };
        (self.data, used_last_bits)
    }
}

#[derive(Debug, Clone)]
pub(super) struct Rar5Filter {
    pub(super) block_start: usize,
    pub(super) block_length: usize,
    pub(super) filter_type: u8,
    pub(super) channels: usize,
}

fn read_rar5_filter_vint(br: &mut BitReader<'_>) -> Result<usize> {
    let byte_count = (br.read_bits(2)? as usize) + 1;
    let mut val = 0usize;
    for i in 0..byte_count {
        val |= (br.read_bits(8)? as usize) << (i * 8);
    }
    Ok(val)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse2")]
unsafe fn undo_delta_sse2(groups: &mut [[u8; 16]], carry: &mut u8) {
    use std::arch::x86_64::*;
    for group in groups {
        let mut sum = _mm_loadu_si128(group.as_ptr().cast());
        sum = _mm_add_epi8(sum, _mm_slli_si128::<1>(sum));
        sum = _mm_add_epi8(sum, _mm_slli_si128::<2>(sum));
        sum = _mm_add_epi8(sum, _mm_slli_si128::<4>(sum));
        sum = _mm_add_epi8(sum, _mm_slli_si128::<8>(sum));
        _mm_storeu_si128(
            group.as_mut_ptr().cast(),
            _mm_sub_epi8(_mm_set1_epi8(*carry as i8), sum),
        );
        *carry = group[15];
    }
}

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[target_feature(enable = "neon")]
unsafe fn undo_delta_neon(groups: &mut [[u8; 16]], carry: &mut u8) {
    use std::arch::aarch64::*;
    let zero = vdupq_n_u8(0);
    for group in groups {
        let mut sum = vld1q_u8(group.as_ptr());
        sum = vaddq_u8(sum, vextq_u8::<15>(zero, sum));
        sum = vaddq_u8(sum, vextq_u8::<14>(zero, sum));
        sum = vaddq_u8(sum, vextq_u8::<12>(zero, sum));
        sum = vaddq_u8(sum, vextq_u8::<8>(zero, sum));
        vst1q_u8(group.as_mut_ptr(), vsubq_u8(vdupq_n_u8(*carry), sum));
        *carry = group[15];
    }
}

// Decode 16 differential bytes with a vector prefix sum. The last byte carries
// into the next group, and each interleaved channel has its own carry.
pub(super) fn undo_delta(bytes: &mut [u8]) {
    let mut carry = 0u8;
    #[cfg(target_arch = "x86_64")]
    let bytes = if crate::simd::caps().sse2() {
        let (groups, tail) = bytes.as_chunks_mut::<16>();
        // SAFETY: SSE2 support verified via the shared SIMD dispatch.
        unsafe { undo_delta_sse2(groups, &mut carry) };
        tail
    } else {
        bytes
    };
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    let bytes = if crate::simd::neon() {
        let (groups, tail) = bytes.as_chunks_mut::<16>();
        // SAFETY: NEON support verified via the shared SIMD dispatch.
        unsafe { undo_delta_neon(groups, &mut carry) };
        tail
    } else {
        bytes
    };
    for byte in bytes {
        carry = carry.wrapping_sub(*byte);
        *byte = carry;
    }
}

#[cfg(test)]
pub(super) fn apply_rar5_filter(buf: &mut [u8], f: &Rar5Filter, file_offset: usize) {
    let mut delta_scratch = Vec::new();
    apply_rar5_filter_with_scratch(buf, f, file_offset, &mut delta_scratch);
}

fn apply_rar5_filter_with_scratch(
    buf: &mut [u8],
    f: &Rar5Filter,
    file_offset: usize,
    delta_scratch: &mut Vec<u8>,
) {
    let data_size = buf.len();
    match f.filter_type {
        // FILTER_DELTA (0)
        0 => {
            let channels = f.channels.max(1);
            if channels == 1 {
                undo_delta(buf);
                return;
            }
            delta_scratch.clear();
            delta_scratch.resize(data_size, 0);
            let dst = &mut delta_scratch[..data_size];
            let mut rest = &mut *buf;
            for channel in 0..channels.min(data_size) {
                let len = (data_size - channel).div_ceil(channels);
                let (src, next) = rest.split_at_mut(len);
                undo_delta(src);
                for (slot, &value) in dst[channel..].iter_mut().step_by(channels).zip(src.iter()) {
                    *slot = value;
                }
                rest = next;
            }
            buf.copy_from_slice(dst);
        }
        // FILTER_E8 (1) and FILTER_E8E9 (2)
        1 | 2 => {
            let file_size: i32 = 0x100_0000;
            let cmp_e9 = f.filter_type == 2;
            let mut cur = 0usize;
            while cur + 4 < data_size {
                let candidates = &buf[cur..data_size - 4];
                let hit = if cmp_e9 {
                    memchr::memchr2(0xe8, 0xe9, candidates)
                } else {
                    memchr::memchr(0xe8, candidates)
                };
                let Some(index) = hit else { break };
                cur += index + 1;
                let cur_pos = file_offset.wrapping_add(cur) as i32;
                let addr = i32::from_le_bytes(buf[cur..cur + 4].try_into().unwrap());
                let new_addr = if addr < 0 {
                    if addr.wrapping_add(cur_pos) >= 0 {
                        addr + file_size
                    } else {
                        addr
                    }
                } else if addr < file_size {
                    addr.wrapping_sub(cur_pos)
                } else {
                    addr
                };
                buf[cur..cur + 4].copy_from_slice(&new_addr.to_le_bytes());
                cur += 4;
            }
        }
        // FILTER_ARM (3)
        3 => {
            use wide::u32x4;
            let (chunks, tail) = buf.as_chunks_mut::<16>();
            let tag = u32x4::splat(0xeb000000);
            let mask = u32x4::splat(0x00ffffff);
            let mut address = (file_offset as u32) >> 2;
            for chunk in chunks {
                let words = u32x4::new(std::array::from_fn(|i| {
                    u32::from_le_bytes(chunk[4 * i..4 * i + 4].try_into().unwrap())
                }));
                let pos =
                    (u32x4::splat(address) + u32x4::new([0, 1, 2, 3])) & u32x4::splat(0x3fffffff);
                let filtered = (words & !mask)
                    .cmp_eq(tag)
                    .blend(((words - pos) & mask) | tag, words);
                for (dst, value) in chunk
                    .as_chunks_mut::<4>()
                    .0
                    .iter_mut()
                    .zip(filtered.to_array())
                {
                    *dst = value.to_le_bytes();
                }
                address = address.wrapping_add(4) & 0x3fffffff;
            }
            for word in tail.as_chunks_mut::<4>().0 {
                if word[3] == 0xeb {
                    let value = u32::from_le_bytes(*word).wrapping_sub(address);
                    word[..3].copy_from_slice(&value.to_le_bytes()[..3]);
                }
                address = address.wrapping_add(1) & 0x3fffffff;
            }
        }
        _ => {}
    }
}

/// RAR 1.5-2.9 dictionary maximum (4 MiB); also the minimum history the RAR5 stream decoder keeps.
pub const RAR4_DICT_SIZE: u64 = 4 * 1024 * 1024;
/// Dictionary size placeholder for callers that do not know the declared RAR5 dictionary:
/// older history is spooled on demand up to the RAR7 addressable distance.
pub const RAR5_DICT_UNKNOWN: u64 = u64::MAX;

/// Dictionary size (bytes) declared by a RAR5 file header's compression-information field.
///
/// Per the public RAR 5.0 / 7.0 archive format description: bits 10..=14 hold the exponent
/// `N` (size = 128 KiB << N); for algorithm version 1 (RAR 7.0) bits 15..=19 add `F`
/// thirty-seconds of that base (size += base / 32 * F), allowing non-power-of-two sizes.
pub fn rar5_dict_size(comp_info: u64) -> u64 {
    let version = comp_info & 0x3F;
    let n = (comp_info >> 10) & 0x1F;
    let base = (128u64 * 1024) << n;
    if version >= 1 {
        let frac = (comp_info >> 15) & 0x1F;
        base + (base / 32) * frac
    } else {
        base
    }
}

/// Stateful streaming RAR5 block LZ77 + Canonical Huffman + Filter decompressor.
/// Supports incremental volume-by-volume Direct Unpack (writing decoded plaintext on Volume 1
/// as soon as each compressed block completes!) as well as solid archives across multiple files.
pub struct Rar5StreamDecoder {
    in_buf: Vec<u8>,
    in_byte_pos: usize,
    /// Sliding dictionary window (retains only the trailing dictionary window once emitted)
    window: Vec<u8>,
    /// Number of bytes already discarded from the front of `window` for the current file
    window_discarded: usize,
    /// Start offset in `window` for the current file
    file_start: usize,
    /// Number of bytes already emitted to caller for the current file (total logical file offset)
    emitted_in_file: usize,
    /// Expected unpacked size of current file (`None` when `FHFL_UNPUNKNOWN` is set)
    expected_unpacked: Option<usize>,
    /// Distance code count: 64 for RAR 5.0, 80 for RAR 7.0 large-dict
    dc: usize,
    /// History (bytes) that must stay addressable behind the output position: the declared
    /// dictionary size, never below 4 MiB. Already-emitted bytes older than this may be dropped.
    dict_retain: usize,
    history: history::History,
    main_tbl: HuffTable,
    dist_tbl: HuffTable,
    low_dist_tbl: HuffTable,
    rep_len_tbl: HuffTable,
    old_dist: [usize; 4],
    last_length: usize,
    filters: Vec<Rar5Filter>,
    filter_scratch: Vec<u8>,
    delta_scratch: Vec<u8>,
    finished: bool,
    output_failed: bool,
}

impl Rar5StreamDecoder {
    /// `dict_size` is the dictionary size declared in the file header (see [`rar5_dict_size`]);
    /// pass [`RAR5_DICT_UNKNOWN`] when it is not known.
    pub fn new(unpacked_size: Option<usize>, use_large_dc: bool, dict_size: u64) -> Self {
        Self {
            in_buf: Vec::new(),
            in_byte_pos: 0,
            window: Vec::new(),
            window_discarded: 0,
            file_start: 0,
            emitted_in_file: 0,
            expected_unpacked: unpacked_size,
            dc: if use_large_dc { 80 } else { 64 },
            dict_retain: Self::retain_for(dict_size),
            history: history::History::default(),
            main_tbl: HuffTable::default(),
            dist_tbl: HuffTable::default(),
            low_dist_tbl: HuffTable::default(),
            rep_len_tbl: HuffTable::default(),
            old_dist: [1usize; 4],
            last_length: 0,
            filters: Vec::new(),
            filter_scratch: Vec::new(),
            delta_scratch: Vec::new(),
            finished: false,
            output_failed: false,
        }
    }

    fn retain_for(dict_size: u64) -> usize {
        usize::try_from(dict_size.max(RAR4_DICT_SIZE)).unwrap_or(usize::MAX)
    }

    /// Reset state for the next file in the archive (preserving sliding window when `solid == true`).
    pub fn start_next_file(
        &mut self,
        unpacked_size: Option<usize>,
        solid: bool,
        use_large_dc: bool,
        dict_size: u64,
    ) {
        self.in_buf.clear();
        self.in_byte_pos = 0;
        self.expected_unpacked = unpacked_size;
        self.dc = if use_large_dc { 80 } else { 64 };
        let retain = Self::retain_for(dict_size);
        // A solid continuation may still reference history kept for an earlier file.
        self.dict_retain = if solid {
            self.dict_retain.max(retain)
        } else {
            retain
        };
        self.filters.clear();
        self.finished = false;
        if !solid {
            self.output_failed = false;
            self.window.clear();
            self.history = history::History::default();
            if self.window.capacity() > 8 * 1024 * 1024 {
                self.window = Vec::new();
            }
            self.window_discarded = 0;
            self.file_start = 0;
            self.old_dist = [1usize; 4];
            self.last_length = 0;
        } else {
            self.window_discarded = 0;
            self.file_start = self.window.len();
        }
        self.emitted_in_file = 0;
    }

    /// Append newly arrived compressed bytes (e.g., from a Direct Unpack volume).
    pub fn feed(&mut self, compressed_chunk: &[u8]) {
        self.in_buf.extend_from_slice(compressed_chunk);
    }

    /// Decode all complete RAR5 blocks currently buffered and return newly available plaintext bytes
    /// immediately (safe to flush to `_UNPACK_/` before subsequent volumes arrive!).
    pub fn decode_available(&mut self) -> Result<Vec<u8>> {
        self.decode_available_cancellable(None)
    }

    /// Decode all complete RAR5 blocks currently buffered with cooperative cancellation.
    pub fn decode_available_cancellable(&mut self, cancel: Option<&AtomicBool>) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.decode_available_with(cancel, |chunk| {
            out.extend_from_slice(chunk);
            Ok(())
        })?;
        Ok(out)
    }

    /// Decode all complete RAR5 blocks currently buffered and emit ready plaintext directly to
    /// `on_chunk` without copying out of the sliding window when no filter overlaps the slice.
    pub fn decode_available_with<F>(
        &mut self,
        cancel: Option<&AtomicBool>,
        mut on_chunk: F,
    ) -> Result<()>
    where
        F: FnMut(&[u8]) -> Result<()>,
    {
        if self.output_failed {
            return Err(NzbError::Archive(
                "RAR5 decoder output previously failed".into(),
            ));
        }
        self.decode_blocks_cancellable(cancel, &mut on_chunk)?;
        self.flush_ready(&mut on_chunk)
    }

    fn flush_ready(&mut self, on_chunk: &mut Rar5Sink<'_>) -> Result<()> {
        let produced = self.window_discarded + self.window.len().saturating_sub(self.file_start);
        let mut limit = produced;
        // A filter crossing the candidate boundary must remain entirely pending,
        // including overlapping filters earlier in the descriptor list.
        for f in self.filters.iter().rev() {
            if f.block_start.saturating_add(f.block_length) > limit {
                limit = limit.min(f.block_start);
            }
        }
        if produced.saturating_sub(limit) > history::MAX_PENDING {
            self.output_failed = true;
            return Err(NzbError::Archive(
                "RAR5 filter span exceeds pending output limit".into(),
            ));
        }
        self.emit_range_with(limit, false, on_chunk)?;
        if let Err(err) = self.trim_window_if_safe() {
            self.output_failed = true;
            return Err(err);
        }
        Ok(())
    }

    fn decode_blocks_cancellable(
        &mut self,
        cancel: Option<&AtomicBool>,
        on_chunk: &mut Rar5Sink<'_>,
    ) -> Result<()> {
        let mut in_buf = std::mem::take(&mut self.in_buf);
        let start = self.in_byte_pos;
        let res = self.decode_blocks_from_slice(&in_buf[start..], cancel, Some(on_chunk));
        match res {
            Ok(consumed) => {
                let new_pos = start + consumed;
                if new_pos >= in_buf.len() {
                    in_buf.clear();
                } else if new_pos > 0 {
                    in_buf.drain(..new_pos);
                }
                self.in_buf = in_buf;
                self.in_byte_pos = 0;
                Ok(())
            }
            Err(e) => {
                self.in_buf = in_buf;
                Err(e)
            }
        }
    }

    fn decode_blocks_from_slice(
        &mut self,
        input: &[u8],
        cancel: Option<&AtomicBool>,
        mut sink: Option<&mut Rar5Sink<'_>>,
    ) -> Result<usize> {
        const NC: usize = 306;
        const LDC: usize = 16;
        const RC: usize = 44;
        const BC: usize = 20;

        let mut flush_at = self.window.len().saturating_add(history::FLUSH_STEP);
        let mut target_win_len = self
            .expected_unpacked
            .map(|sz| {
                self.file_start
                    .saturating_add(sz.saturating_sub(self.window_discarded))
            })
            .unwrap_or(usize::MAX);
        let mut pos = 0usize;

        while !self.finished && self.window.len() < target_win_len {
            if is_cancelled(cancel) {
                return Err(NzbError::Cancelled);
            }
            let avail = input.len().saturating_sub(pos);
            if avail < 2 {
                break;
            }
            let block_flags = input[pos];
            let block_bit_size = ((block_flags & 7) + 1) as usize;
            let byte_count = (((block_flags >> 3) & 3) + 1) as usize;
            if byte_count == 4 {
                return Err(NzbError::Archive("Invalid RAR5 block byte count".into()));
            }
            let hdr_len = 2 + byte_count;
            if avail < hdr_len {
                break;
            }
            let is_last = (block_flags & 0x40) != 0;
            let table_present = (block_flags & 0x80) != 0;
            let block_csum = input[pos + 1];

            let mut block_size = 0usize;
            let mut calc_csum = 0x5Au8 ^ block_flags;
            for i in 0..byte_count {
                let b = input[pos + 2 + i];
                calc_csum ^= b;
                block_size |= (b as usize) << (i * 8);
            }
            if calc_csum != block_csum {
                return Err(NzbError::Archive(
                    "RAR5 compressed block header checksum mismatch".into(),
                ));
            }
            if avail < hdr_len + block_size {
                // Wait for remaining bytes of this block from the next volume!
                break;
            }

            let body_start = pos + hdr_len;
            let body_end = body_start + block_size;
            let mut br = BitReader::new(&input[body_start..body_end]);
            let block_end_bit = if block_size == 0 {
                0
            } else {
                (block_size - 1) * 8 + block_bit_size
            };

            if table_present {
                let mut bit_lengths = [0u8; BC];
                let mut i = 0;
                while i < BC {
                    let len = br.read_bits(4)? as u8;
                    if len == 15 {
                        let zero_cnt = br.read_bits(4)? as usize;
                        if zero_cnt == 0 {
                            bit_lengths[i] = 15;
                            i += 1;
                        } else {
                            let rep = (zero_cnt + 2).min(BC - i);
                            for _ in 0..rep {
                                bit_lengths[i] = 0;
                                i += 1;
                            }
                        }
                    } else {
                        bit_lengths[i] = len;
                        i += 1;
                    }
                }
                let pre_tbl = HuffTable::from_lengths(&bit_lengths)?;
                let dc = self.dc;
                let total_syms = NC + dc + LDC + RC;
                debug_assert!(total_syms <= 446);
                let mut table = [0u8; 446];
                let mut idx = 0;
                while idx < total_syms {
                    let sym = pre_tbl.decode(&mut br)? as usize;
                    if sym < 16 {
                        table[idx] = sym as u8;
                        idx += 1;
                    } else if sym < 18 {
                        let rep = if sym == 16 {
                            br.read_bits(3)? as usize + 3
                        } else {
                            br.read_bits(7)? as usize + 11
                        };
                        if idx == 0 {
                            return Err(NzbError::Archive(
                                "Invalid RAR5 Huffman repeat at index 0".into(),
                            ));
                        }
                        let prev = table[idx - 1];
                        for _ in 0..rep.min(total_syms - idx) {
                            table[idx] = prev;
                            idx += 1;
                        }
                    } else {
                        let rep = if sym == 18 {
                            br.read_bits(3)? as usize + 3
                        } else {
                            br.read_bits(7)? as usize + 11
                        };
                        for _ in 0..rep.min(total_syms - idx) {
                            table[idx] = 0;
                            idx += 1;
                        }
                    }
                }
                self.main_tbl = HuffTable::from_lengths(&table[0..NC])?;
                self.dist_tbl = HuffTable::from_lengths(&table[NC..NC + dc])?;
                self.low_dist_tbl = HuffTable::from_lengths(&table[NC + dc..NC + dc + LDC])?;
                self.rep_len_tbl = HuffTable::from_lengths(&table[NC + dc + LDC..total_syms])?;
            }

            while br.bit_pos < block_end_bit && self.window.len() < target_win_len {
                if is_cancelled(cancel) {
                    return Err(NzbError::Cancelled);
                }
                if self.window.len() >= flush_at {
                    if let Some(out) = sink.as_deref_mut() {
                        let before = self.window.len();
                        self.flush_ready(out)?;
                        target_win_len = target_win_len.saturating_sub(before - self.window.len());
                    }
                    flush_at = self.window.len().saturating_add(history::FLUSH_STEP);
                }
                const HEADROOM: usize = 65536 + 8192;
                self.reserve_window(
                    (target_win_len - self.window.len()).min(HEADROOM),
                    sink.is_some(),
                )?;
                // Reserve a full match past the literal run unless we already have
                // capacity for the entire declared output (then all matches clip to it).
                let batch_end = flush_at.min(if target_win_len <= self.window.capacity() {
                    target_win_len
                } else {
                    self.window.capacity() - 8192
                });
                let mut batch_rem = 65536u32;
                while batch_rem > 0 && br.bit_pos < block_end_bit && self.window.len() < batch_end {
                    batch_rem -= 1;
                    let mut sym = self.main_tbl.decode(&mut br)? as usize;
                    if sym < 256 {
                        let cur_len = self.window.len();
                        let max_run = (batch_end - cur_len).min(batch_rem as usize + 1);
                        let spare = self.window.spare_capacity_mut();
                        spare[0].write(sym as u8);
                        let (fast_n, mut next_sym) = self.main_tbl.decode_fast_literals(
                            &mut br,
                            &mut spare[1..max_run],
                            block_end_bit,
                        )?;
                        let mut n = 1 + fast_n;
                        if next_sym.is_none() {
                            while n < max_run && br.bit_pos < block_end_bit {
                                let s = self.main_tbl.decode(&mut br)? as usize;
                                if s < 256 {
                                    spare[n].write(s as u8);
                                    n += 1;
                                } else {
                                    next_sym = Some(s);
                                    break;
                                }
                            }
                        }
                        // SAFETY: `spare[0..n]` was initialized and `n <= max_run <= capacity - cur_len`.
                        unsafe {
                            self.window.set_len(cur_len + n);
                        }
                        batch_rem = batch_rem.saturating_sub((n - 1) as u32);
                        if let Some(s) = next_sym {
                            sym = s;
                        } else {
                            continue;
                        }
                    }
                    if sym == 256 {
                        // RAR5 executable / structured filter descriptor
                        let rel_start = read_rar5_filter_vint(&mut br)?;
                        let block_length = read_rar5_filter_vint(&mut br)?;
                        let filter_type = br.read_bits(3)? as u8;
                        let channels = if filter_type == 0 {
                            (br.read_bits(5)? as usize) + 1
                        } else {
                            1
                        };
                        let cur_file_pos = self.window_discarded
                            + self.window.len().saturating_sub(self.file_start);
                        if self.filters.len() >= 65536 {
                            return Err(NzbError::Archive("Too many pending RAR5 filters".into()));
                        }
                        self.filters.push(Rar5Filter {
                            block_start: cur_file_pos.saturating_add(rel_start),
                            block_length,
                            filter_type,
                            channels,
                        });
                    } else if sym == 257 {
                        if self.last_length > 0 {
                            self.copy_match(self.old_dist[0], self.last_length, target_win_len)?;
                        }
                    } else if (258..262).contains(&sym) {
                        let idx = sym - 258;
                        let dist = self.old_dist[idx];
                        for j in (1..=idx).rev() {
                            self.old_dist[j] = self.old_dist[j - 1];
                        }
                        self.old_dist[0] = dist;
                        let len_slot = self.rep_len_tbl.decode(&mut br)? as usize;
                        let length = slot_to_length(len_slot, &mut br)?;
                        self.last_length = length;
                        self.copy_match(dist, length, target_win_len)?;
                    } else {
                        let len_slot = sym - 262;
                        let mut length = slot_to_length(len_slot, &mut br)?;
                        let dist_slot = self.dist_tbl.decode(&mut br)? as usize;
                        let dist = if dist_slot < 4 {
                            dist_slot + 1
                        } else {
                            let extra_bits = (dist_slot / 2) - 1;
                            let base = (2u64 + (dist_slot & 1) as u64) << extra_bits;
                            let extra = if extra_bits >= 4 {
                                let high_bits = extra_bits - 4;
                                let hi = if high_bits > 32 {
                                    ((br.read_bits(high_bits - 32)? as u64) << 32)
                                        | br.read_bits(32)? as u64
                                } else if high_bits > 0 {
                                    br.read_bits(high_bits)? as u64
                                } else {
                                    0
                                };
                                (hi << 4) + self.low_dist_tbl.decode(&mut br)? as u64
                            } else {
                                br.read_bits(extra_bits)? as u64
                            };
                            usize::try_from(base + extra + 1).map_err(|_| {
                                NzbError::Archive(
                                    "RAR5 distance exceeds platform address space".into(),
                                )
                            })?
                        };
                        if dist > 0x100 {
                            length += 1;
                            if dist > 0x2000 {
                                length += 1;
                                if dist > 0x40000 {
                                    length += 1;
                                }
                            }
                        }
                        self.old_dist[3] = self.old_dist[2];
                        self.old_dist[2] = self.old_dist[1];
                        self.old_dist[1] = self.old_dist[0];
                        self.old_dist[0] = dist;
                        self.last_length = length;
                        self.copy_match(dist, length, target_win_len)?;
                    }
                }
            }

            pos = body_end;
            if is_last {
                self.finished = true;
                break;
            }
        }
        Ok(pos)
    }

    fn emit_range_with(
        &mut self,
        safe_limit: usize,
        clip_remaining_filters: bool,
        on_chunk: &mut Rar5Sink<'_>,
    ) -> Result<()> {
        let emit_base = self.emitted_in_file;
        let has_bytes = safe_limit > emit_base;
        let has_applicable_filter = has_bytes
            && self.filters.iter().any(|f| {
                if clip_remaining_filters {
                    f.block_start >= emit_base && f.block_start < safe_limit
                } else {
                    let f_end = f.block_start.saturating_add(f.block_length);
                    f_end <= safe_limit && f.block_start >= emit_base && f_end > f.block_start
                }
            });

        if !has_applicable_filter {
            if clip_remaining_filters {
                self.filters.clear();
            } else {
                self.filters
                    .retain(|f| f.block_start.saturating_add(f.block_length) > safe_limit);
            }
            if has_bytes {
                let rel_start = self.file_start + emit_base.saturating_sub(self.window_discarded);
                let rel_end = self.file_start + safe_limit.saturating_sub(self.window_discarded);
                if let Err(e) = on_chunk(&self.window[rel_start..rel_end]) {
                    self.output_failed = true;
                    return Err(e);
                }
                self.emitted_in_file = safe_limit;
            }
            return Ok(());
        }

        // Apply ready filters to the reusable scratch copy — NEVER mutate `self.window`
        // in-place, because RAR5 LZ77 back-references always read pre-filter dictionary bytes.
        let rel_start = self.file_start + emit_base.saturating_sub(self.window_discarded);
        let rel_end = self.file_start + safe_limit.saturating_sub(self.window_discarded);
        self.filter_scratch.clear();
        self.filter_scratch
            .extend_from_slice(&self.window[rel_start..rel_end]);

        if clip_remaining_filters {
            for f in self.filters.drain(..) {
                if f.block_start >= emit_base && f.block_start < safe_limit {
                    let o_start = f.block_start - emit_base;
                    let o_end =
                        f.block_start.saturating_add(f.block_length).min(safe_limit) - emit_base;
                    apply_rar5_filter_with_scratch(
                        &mut self.filter_scratch[o_start..o_end],
                        &f,
                        f.block_start,
                        &mut self.delta_scratch,
                    );
                }
            }
        } else {
            let mut idx = 0;
            while idx < self.filters.len() {
                let f_end = self.filters[idx]
                    .block_start
                    .saturating_add(self.filters[idx].block_length);
                if f_end <= safe_limit {
                    let f = self.filters.remove(idx);
                    if f.block_start >= emit_base && f_end > f.block_start {
                        let o_start = f.block_start - emit_base;
                        let o_end = f_end - emit_base;
                        apply_rar5_filter_with_scratch(
                            &mut self.filter_scratch[o_start..o_end],
                            &f,
                            f.block_start,
                            &mut self.delta_scratch,
                        );
                    }
                } else {
                    idx += 1;
                }
            }
        }
        if let Err(e) = on_chunk(&self.filter_scratch) {
            self.output_failed = true;
            return Err(e);
        }
        self.emitted_in_file = safe_limit;
        Ok(())
    }

    /// Finalize stream after final volume has been fed; returns remaining plaintext bytes.
    pub fn finish(&mut self) -> Result<Vec<u8>> {
        self.finish_cancellable(None)
    }

    /// Finalize stream with cooperative cancellation.
    pub fn finish_cancellable(&mut self, cancel: Option<&AtomicBool>) -> Result<Vec<u8>> {
        let mut tail = Vec::new();
        self.finish_with(cancel, |chunk| {
            tail.extend_from_slice(chunk);
            Ok(())
        })?;
        Ok(tail)
    }

    /// Finalize stream with cooperative cancellation and emit remaining plaintext directly to `on_chunk`.
    pub fn finish_with<F>(&mut self, cancel: Option<&AtomicBool>, mut on_chunk: F) -> Result<()>
    where
        F: FnMut(&[u8]) -> Result<()>,
    {
        if self.output_failed {
            return Err(NzbError::Archive(
                "RAR5 decoder output previously failed".into(),
            ));
        }
        self.decode_available_with(cancel, &mut on_chunk)?;
        if is_cancelled(cancel) {
            return Err(NzbError::Cancelled);
        }
        let produced_in_file =
            self.window_discarded + self.window.len().saturating_sub(self.file_start);
        if produced_in_file > self.emitted_in_file {
            self.emit_range_with(produced_in_file, true, &mut on_chunk)?;
        } else {
            self.filters.clear();
        }
        if let Some(exp) = self.expected_unpacked {
            if produced_in_file != exp {
                return Err(NzbError::Archive(format!(
                    "RAR5 decompressed length mismatch: expected {exp}, got {produced_in_file}"
                )));
            }
        }
        Ok(())
    }

    fn decode_slice_into_vec(mut self, compressed: &[u8], unpacked_size: usize) -> Result<Vec<u8>> {
        self.decode_blocks_from_slice(compressed, None, None)?;
        let produced_in_file = self.window.len();
        if produced_in_file != unpacked_size {
            return Err(NzbError::Archive(format!(
                "RAR5 decompressed length mismatch: expected {unpacked_size}, got {produced_in_file}"
            )));
        }
        // Decoder is consumed so applying filters directly to `self.window` is safe and avoids copying.
        for f in self.filters.drain(..) {
            if f.block_start < produced_in_file {
                let o_end = f
                    .block_start
                    .saturating_add(f.block_length)
                    .min(produced_in_file);
                if o_end > f.block_start {
                    apply_rar5_filter_with_scratch(
                        &mut self.window[f.block_start..o_end],
                        &f,
                        f.block_start,
                        &mut self.delta_scratch,
                    );
                }
            }
        }
        Ok(self.window)
    }
}

/// Decode a RAR5 compressed stream (methods 1..=5) per the RAR 5.0 block LZ77+Huffman+Filter format.
pub fn decompress_rar5_stream(compressed: &[u8], unpacked_size: usize) -> Result<Vec<u8>> {
    Rar5StreamDecoder::new(Some(unpacked_size), false, RAR5_DICT_UNKNOWN)
        .decode_slice_into_vec(compressed, unpacked_size)
}

fn slot_to_length(slot: usize, br: &mut BitReader<'_>) -> Result<usize> {
    if slot < 8 {
        Ok(2 + slot)
    } else {
        let lbits = (slot / 4) - 1;
        let base = 2 + ((4 + (slot & 3)) << lbits);
        let extra = br.read_bits(lbits)? as usize;
        Ok(base + extra)
    }
}

fn copy_lz_match(out: &mut Vec<u8>, dist: usize, length: usize, limit: usize) -> Result<()> {
    if dist == 0 || dist > out.len() {
        return Err(NzbError::Archive(format!(
            "Invalid RAR LZ distance {dist} at output pos {}",
            out.len()
        )));
    }
    let count = length.min(limit.saturating_sub(out.len()));
    let start = out.len();
    let src = start - dist;
    if dist == 1 {
        out.resize(start + count, out[src]);
    } else if dist >= count {
        out.reserve(count);
        // SAFETY: `out.reserve(count)` ensures `capacity >= start + count`;
        // `dist >= count` guarantees `[src..src + count)` and `[start..start + count)` do not overlap.
        unsafe {
            let ptr = out.as_mut_ptr();
            std::ptr::copy_nonoverlapping(ptr.add(src), ptr.add(start), count);
            out.set_len(start + count);
        }
    } else {
        // Seed one period; double the initialized run using the platform bulk copy.
        // This preserves byte-at-a-time LZ overlap even when distance < vector width.
        out.reserve(count);
        let mut written = count.min(dist);
        out.extend_from_within(src..src + written);
        while written < count {
            let n = written.min(count - written);
            out.extend_from_within(start..start + n);
            written += n;
        }
    }
    Ok(())
}

/// Encode bytes into a valid multi-block RAR5 compressed stream (16 KiB per block so streaming
/// Direct Unpack can decode and flush early blocks immediately on Volume 1!).
pub fn compress_rar5_stream(data: &[u8]) -> Vec<u8> {
    if data.is_empty() {
        return compress_rar5_single_block(&[], true, true);
    }
    const BLOCK_CHUNK: usize = 16 * 1024;
    let total_blocks = data.len().div_ceil(BLOCK_CHUNK);
    let mut out = Vec::new();
    for (bidx, chunk) in data.chunks(BLOCK_CHUNK).enumerate() {
        let is_first = bidx == 0;
        let is_last = bidx + 1 == total_blocks;
        out.extend_from_slice(&compress_rar5_single_block(chunk, is_first, is_last));
    }
    out
}

fn compress_rar5_single_block(data: &[u8], table_present: bool, is_last: bool) -> Vec<u8> {
    const NC: usize = 306;
    const DC: usize = 64;
    const LDC: usize = 16;
    const RC: usize = 44;

    let mut bw = BitWriter::new();

    if table_present {
        let mut pre_lens = [0u8; 20];
        for &s in &[0usize, 3, 4, 8, 9, 16, 18, 19] {
            pre_lens[s] = 3;
        }
        for &l in &pre_lens {
            bw.write_bits(l as u32, 4);
        }
        let write_pre = |bw: &mut BitWriter, sym: usize| {
            let code = match sym {
                0 => 0,
                3 => 1,
                4 => 2,
                8 => 3,
                9 => 4,
                16 => 5,
                18 => 6,
                19 => 7,
                _ => unreachable!(),
            };
            bw.write_bits(code, 3);
        };
        let write_zeros = |bw: &mut BitWriter, mut count: usize| {
            while count >= 11 {
                let chunk = count.min(138);
                write_pre(bw, 19);
                bw.write_bits((chunk - 11) as u32, 7);
                count -= chunk;
            }
            while count >= 3 {
                let chunk = count.min(10);
                write_pre(bw, 18);
                bw.write_bits((chunk - 3) as u32, 3);
                count -= chunk;
            }
            for _ in 0..count {
                write_pre(bw, 0);
            }
        };

        // Main table (306) with EXACT Kraft sum 1.0:
        // 0..248 -> len 8 (0x00..=0xF7), 248..256 -> len 9 (0x1F0..=0x1F7), 262..270 -> len 9 (0x1F8..=0x1FF)
        for _ in 0..248 {
            write_pre(&mut bw, 8);
        }
        for _ in 0..8 {
            write_pre(&mut bw, 9);
        }
        write_zeros(&mut bw, 6);
        for _ in 0..8 {
            write_pre(&mut bw, 9);
        }
        write_zeros(&mut bw, NC - 270);

        for _ in 0..16 {
            write_pre(&mut bw, 4);
        }
        write_zeros(&mut bw, DC - 16);

        for _ in 0..LDC {
            write_pre(&mut bw, 4);
        }

        for _ in 0..8 {
            write_pre(&mut bw, 3);
        }
        write_zeros(&mut bw, RC - 8);
    }

    let mut pos = 0usize;
    while pos < data.len() {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        let max_dist = pos.min(256);
        let max_len = (data.len() - pos).min(9);
        if max_len >= 3 {
            for d in 1..=max_dist {
                let mut l = 0usize;
                while l < max_len && data[pos - d + l] == data[pos + l] {
                    l += 1;
                }
                if l >= 3 && l > best_len {
                    best_len = l;
                    best_dist = d;
                    if best_len == 9 {
                        break;
                    }
                }
            }
        }

        if best_len >= 3 {
            let len_slot = best_len - 2;
            bw.write_bits((0x1F8 + len_slot) as u32, 9);
            let d0 = best_dist - 1;
            if d0 < 4 {
                bw.write_bits(d0 as u32, 4);
            } else {
                let bits = (usize::BITS - d0.leading_zeros() - 1) as usize;
                let extra_bits = bits - 1;
                let second_bit = (d0 >> extra_bits) & 1;
                let dist_slot = (extra_bits + 1) * 2 + second_bit;
                let extra_mask = (1usize << extra_bits) - 1;
                let extra = d0 & extra_mask;
                bw.write_bits(dist_slot as u32, 4);
                if extra_bits >= 4 {
                    if extra_bits > 4 {
                        bw.write_bits((extra >> 4) as u32, extra_bits - 4);
                    }
                    bw.write_bits((extra & 0xF) as u32, 4);
                } else {
                    bw.write_bits(extra as u32, extra_bits);
                }
            }
            pos += best_len;
        } else {
            let b = data[pos];
            if b < 248 {
                bw.write_bits(b as u32, 8);
            } else {
                bw.write_bits((0x1F0 + (b as usize - 248)) as u32, 9);
            }
            pos += 1;
        }
    }

    let (payload, last_bits) = bw.finish();
    let block_size = payload.len();
    let byte_count: u8 = if block_size < 256 {
        1
    } else if block_size < 65536 {
        2
    } else {
        3
    };
    let mut flags: u8 = ((last_bits - 1) & 7) | ((byte_count - 1) << 3);
    if is_last {
        flags |= 0x40;
    }
    if table_present {
        flags |= 0x80;
    }
    let mut csum = 0x5Au8 ^ flags;
    let mut hdr = vec![flags, 0];
    for i in 0..byte_count as usize {
        let b = ((block_size >> (i * 8)) & 0xFF) as u8;
        csum ^= b;
        hdr.push(b);
    }
    hdr[1] = csum;
    hdr.extend_from_slice(&payload);
    hdr
}

/// Pure-Rust RAR4 compressed stream decoder dispatching by `unp_ver`:
/// - `unp_ver == 13 | 15`: adaptive Huffman + LZ
/// - `unp_ver >= 29` (RAR 2.9 / 3.x / 4.x): genuine `Rar29Decoder` LZ77 + Canonical Huffman
/// - `unp_ver == 20 | 26` (RAR 2.0 / 2.6): genuine `decompress_rar20_stream` LZ77 + Canonical Huffman
pub fn decompress_rar4_stream_with_state(
    compressed: &[u8],
    unpacked_size: usize,
    unp_ver: u8,
    solid: bool,
    rar29_state: &mut Rar29Decoder,
) -> Result<Vec<u8>> {
    if matches!(unp_ver, 13 | 15) {
        let mut out = Vec::new();
        rar29_state.decode_legacy15(compressed, unpacked_size as u64, solid, &mut out)?;
        return Ok(out);
    }
    if unp_ver == 20 || unp_ver == 26 {
        return decompress_rar20_stream(compressed, unpacked_size);
    }
    if unp_ver < 20 {
        return Err(NzbError::Archive(format!(
            "Unsupported legacy RAR compression version {unp_ver}"
        )));
    }
    rar29_state.decode_file(compressed, unpacked_size, solid)
}

/// Streaming RAR4 compressed decoder writing directly into `out` with O(1) bounded memory
/// and solid state preservation for both RAR 2.0/2.6 and RAR 2.9/3.x/4.x.
pub fn decompress_rar4_stream_to_writer<R: Read, W: Write>(
    reader: R,
    unpacked_size: u64,
    unp_ver: u8,
    solid: bool,
    state: &mut RarArchiveDecoderState,
    out: &mut W,
) -> Result<u64> {
    if matches!(unp_ver, 13 | 15) {
        return state
            .rar29
            .decode_legacy15(reader, unpacked_size, solid, out);
    }
    if unp_ver == 20 || unp_ver == 26 {
        return state
            .rar20
            .decode_to_writer(reader, unpacked_size, solid, out);
    }
    if unp_ver < 20 {
        return Err(NzbError::Archive(format!(
            "Unsupported legacy RAR compression version {unp_ver}"
        )));
    }
    state
        .rar29
        .decode_to_writer(reader, unpacked_size, solid, out)
}

/// Convenience one-shot RAR4 compressed decoder (defaults to RAR 2.9 / 3.x / 4.x `UnpVer == 29`).
pub fn decompress_rar4_stream(compressed: &[u8], unpacked_size: usize) -> Result<Vec<u8>> {
    let mut dec = Rar29Decoder::with_window_size(unpacked_size);
    dec.decode_file(compressed, unpacked_size, false)
}

// ============================================================================
// RAR5 Parser & Writer (Rar!\x1a\x07\x01\x00)
// ============================================================================

/// Persistent decoder state shared across files in solid RAR4 / RAR5 archives.
pub struct RarArchiveDecoderState {
    pub rar5: Rar5StreamDecoder,
    pub rar29: Rar29Decoder,
    pub rar20: Rar20Decoder,
    pub(crate) key_cache: super::crypto::RarKeyCache,
    pub(crate) confirmed_rar350_mode: Option<bool>,
}

impl Default for RarArchiveDecoderState {
    fn default() -> Self {
        Self::new()
    }
}

impl RarArchiveDecoderState {
    pub fn new() -> Self {
        Self {
            rar5: Rar5StreamDecoder::new(None, false, RAR5_DICT_UNKNOWN),
            rar29: Rar29Decoder::new(),
            rar20: Rar20Decoder::new(),
            key_cache: super::crypto::RarKeyCache::default(),
            confirmed_rar350_mode: None,
        }
    }
}
