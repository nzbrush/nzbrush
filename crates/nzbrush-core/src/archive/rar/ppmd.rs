//! Pure-Rust RAR 2.9 / 3.x / 4.x (`UnpVer == 29`) PPMd Variant H decoder.
//!
//! Implements Dmitry Shkarin's exact PPMd Variant H algorithm as used in RAR 2.9/3.x/4.x:
//! - 32-bit carryless `RangeCoder`
//! - Safe index-based `SubAllocator` (zero `unsafe` pointers, exact 12-byte unit layout and
//!   free-list coalescing so OOM-triggered model restarts occur at the exact same symbol as RAR)
//! - `ModelPpm` with `See2Context`, binary symbol prediction (`BinSumm`), and multi-order
//!   context exclusion/rescaling.

use super::bitstream::BitSource;
use crate::error::{NzbError, Result};

const TOP: u32 = 1 << 24;
const BOT: u32 = 1 << 15;

const N1: usize = 4;
const N2: usize = 4;
const N3: usize = 4;
const N4: usize = (128 + 3 - N1 - 2 * N2 - 3 * N3) / 4; // 26
const N_INDEXES: usize = N1 + N2 + N3 + N4; // 38
const UNIT_SIZE: u32 = 12;
const STATE_SIZE: u32 = 6;
const S0_OFF: u32 = 12;
const HEAP_START: u32 = 24;
const MAX_ALLOC_MB: usize = 256;

const MAX_O: usize = 64;
const PERIOD_BITS: i32 = 7;
const TOT_BITS: u32 = 14;
const INTERVAL: u16 = 1 << 7;
const BIN_SCALE: u32 = 1 << 14;
const MAX_FREQ: u8 = 124;

const INIT_BIN_ESC: [u16; 8] = [
    0x3CDD, 0x1F3F, 0x59BF, 0x48F3, 0x64A1, 0x5ABC, 0x6632, 0x6051,
];
const EXP_ESCAPE: [u8; 16] = [25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2];

/// Maximum consecutive zero-filled EOF reads allowed in the range coder before
/// declaring a truncated/corrupt PPMd stream.
const MAX_EOF_ZERO_READS: u32 = 64;

#[derive(Clone, Copy, Default)]
struct RangeCoder {
    low: u32,
    code: u32,
    range: u32,
    eof_zero_reads: u32,
}

impl RangeCoder {
    fn init_decoder<B: BitSource>(&mut self, br: &mut B) -> Result<()> {
        self.low = 0;
        self.code = 0;
        self.range = 0xFFFF_FFFF;
        self.eof_zero_reads = 0;
        for _ in 0..4 {
            let (b, at_eof) = br.read_byte_or_zero()?;
            if at_eof {
                self.eof_zero_reads += 1;
            }
            self.code = (self.code << 8) | (b as u32);
        }
        Ok(())
    }

    #[inline]
    fn current_count(&mut self, scale: u32) -> Option<u32> {
        if scale == 0 {
            return None;
        }
        self.range /= scale;
        if self.range == 0 {
            return None;
        }
        Some(self.code.wrapping_sub(self.low) / self.range)
    }

    #[inline]
    fn get_current_shift_count(&mut self, shift: u32) -> Option<u32> {
        self.range >>= shift;
        if self.range == 0 {
            return None;
        }
        Some(self.code.wrapping_sub(self.low) / self.range)
    }

    #[inline]
    fn decode_subrange(&mut self, sub_low: u32, sub_high: u32) {
        self.low = self.low.wrapping_add(self.range.wrapping_mul(sub_low));
        self.range = self.range.wrapping_mul(sub_high.wrapping_sub(sub_low));
    }

    #[inline]
    fn normalize<B: BitSource>(&mut self, br: &mut B) -> Result<()> {
        while (self.low ^ self.low.wrapping_add(self.range)) < TOP
            || (self.range < BOT && {
                self.range = 0u32.wrapping_sub(self.low) & (BOT - 1);
                true
            })
        {
            if self.range == 0 {
                return Err(NzbError::Archive("RAR4 PPMd range coder underflow".into()));
            }
            let (b, at_eof) = br.read_byte_or_zero()?;
            if at_eof {
                self.eof_zero_reads += 1;
                if self.eof_zero_reads > MAX_EOF_ZERO_READS {
                    return Err(NzbError::Archive("Truncated RAR4 PPMd range stream".into()));
                }
            }
            self.code = (self.code << 8) | (b as u32);
            self.range <<= 8;
            self.low <<= 8;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Default)]
struct State {
    symbol: u8,
    freq: u8,
    successor: u32,
}

#[derive(Clone, Copy, Default)]
struct See2Context {
    summ: u16,
    shift: u8,
    count: u8,
}

impl See2Context {
    #[inline]
    fn dummy() -> Self {
        Self {
            shift: PERIOD_BITS as u8,
            ..Default::default()
        }
    }

    #[inline]
    fn init(&mut self, init_val: u32) {
        self.shift = (PERIOD_BITS - 4) as u8;
        self.summ = (init_val << self.shift) as u16;
        self.count = 4;
    }

    #[inline]
    fn get_mean(&mut self) -> u32 {
        let ret_val = (self.summ >> self.shift) as u32;
        self.summ = self.summ.wrapping_sub(ret_val as u16);
        ret_val + u32::from(ret_val == 0)
    }

    #[inline]
    fn record_escape(&mut self, scale: u32) {
        self.summ = self.summ.wrapping_add(scale as u16);
    }

    #[inline]
    fn update(&mut self) {
        if self.shift < PERIOD_BITS as u8 {
            self.count = self.count.wrapping_sub(1);
            if self.count == 0 {
                self.summ = self.summ.wrapping_add(self.summ);
                self.count = 3u8 << self.shift;
                self.shift += 1;
            }
        }
    }
}

struct SubAllocator {
    sub_allocator_size: u32,
    indx2units: [u8; N_INDEXES],
    units2indx: [u8; 128],
    glue_count: u8,
    free_list: [u32; N_INDEXES],
    p_text: u32,
    units_start: u32,
    fake_units_start: u32,
    lo_unit: u32,
    hi_unit: u32,
    heap_end: u32,
    heap: Vec<u8>,
}

impl Default for SubAllocator {
    fn default() -> Self {
        Self::new()
    }
}

impl SubAllocator {
    fn new() -> Self {
        let mut indx2units = [0u8; N_INDEXES];
        let mut units2indx = [0u8; 128];
        let mut i = 0usize;
        let mut k = 1usize;
        while i < N1 {
            indx2units[i] = k as u8;
            i += 1;
            k += 1;
        }
        k += 1;
        while i < N1 + N2 {
            indx2units[i] = k as u8;
            i += 1;
            k += 2;
        }
        k += 1;
        while i < N1 + N2 + N3 {
            indx2units[i] = k as u8;
            i += 1;
            k += 3;
        }
        k += 1;
        while i < N1 + N2 + N3 + N4 {
            indx2units[i] = k as u8;
            i += 1;
            k += 4;
        }
        let mut idx = 0usize;
        for (slot, dst) in units2indx.iter_mut().enumerate() {
            if (indx2units[idx] as usize) < slot + 1 {
                idx += 1;
            }
            *dst = idx as u8;
        }

        Self {
            sub_allocator_size: 0,
            indx2units,
            units2indx,
            glue_count: 0,
            free_list: [0; N_INDEXES],
            p_text: 0,
            units_start: 0,
            fake_units_start: 0,
            lo_unit: 0,
            hi_unit: 0,
            heap_end: 0,
            heap: Vec::new(),
        }
    }

    #[inline]
    fn allocated_memory(&self) -> u32 {
        self.sub_allocator_size
    }

    fn stop_sub_allocator(&mut self) {
        self.sub_allocator_size = 0;
        self.heap.clear();
        self.heap.shrink_to_fit();
    }

    fn start_sub_allocator(&mut self, sa_size_mb: usize) -> Result<()> {
        if sa_size_mb == 0 || sa_size_mb > MAX_ALLOC_MB {
            return Err(NzbError::Archive(format!(
                "Invalid RAR4 PPMd sub-allocator size {sa_size_mb} MiB"
            )));
        }
        let t = (sa_size_mb as u32) << 20;
        if self.sub_allocator_size == t && !self.heap.is_empty() {
            return Ok(());
        }
        let total_len = (HEAP_START as usize) + (t as usize) + (2 * UNIT_SIZE as usize);
        self.heap.clear();
        self.heap.resize(total_len, 0);
        self.heap_end = HEAP_START + (t / UNIT_SIZE) * UNIT_SIZE;
        self.sub_allocator_size = t;
        Ok(())
    }

    fn init_sub_allocator(&mut self) {
        self.free_list = [0; N_INDEXES];
        self.glue_count = 0;
        self.p_text = HEAP_START;
        let size2 = UNIT_SIZE * ((self.sub_allocator_size / 8) / UNIT_SIZE * 7);
        let size1 = self.sub_allocator_size - size2;
        self.lo_unit = HEAP_START + size1;
        self.units_start = self.lo_unit;
        self.fake_units_start = self.lo_unit;
        self.hi_unit = self.lo_unit + size2;
        // Ensure sentinel block at hi_unit has Stamp != 0xFFFF for glue_free_blocks.
        let hi = self.hi_unit as usize;
        if hi + (UNIT_SIZE as usize) <= self.heap.len() {
            self.heap[hi..hi + (UNIT_SIZE as usize)].fill(0);
        }
    }

    #[inline]
    fn read_u16(&self, off: u32) -> u16 {
        let i = off as usize;
        u16::from_le_bytes([self.heap[i], self.heap[i + 1]])
    }

    #[inline]
    fn write_u16(&mut self, off: u32, val: u16) {
        let i = off as usize;
        let b = val.to_le_bytes();
        self.heap[i] = b[0];
        self.heap[i + 1] = b[1];
    }

    #[inline]
    fn read_u32(&self, off: u32) -> u32 {
        let i = off as usize;
        u32::from_le_bytes([
            self.heap[i],
            self.heap[i + 1],
            self.heap[i + 2],
            self.heap[i + 3],
        ])
    }

    #[inline]
    fn write_u32(&mut self, off: u32, val: u32) {
        let i = off as usize;
        let b = val.to_le_bytes();
        self.heap[i..i + 4].copy_from_slice(&b);
    }

    #[inline]
    fn read_state(&self, off: u32) -> State {
        let i = off as usize;
        State {
            symbol: self.heap[i],
            freq: self.heap[i + 1],
            successor: u32::from_le_bytes([
                self.heap[i + 2],
                self.heap[i + 3],
                self.heap[i + 4],
                self.heap[i + 5],
            ]),
        }
    }

    #[inline]
    fn write_state(&mut self, off: u32, s: State) {
        let i = off as usize;
        self.heap[i] = s.symbol;
        self.heap[i + 1] = s.freq;
        let b = s.successor.to_le_bytes();
        self.heap[i + 2..i + 6].copy_from_slice(&b);
    }

    #[inline]
    fn swap_states(&mut self, a: u32, b: u32) {
        let sa = self.read_state(a);
        let sb = self.read_state(b);
        self.write_state(a, sb);
        self.write_state(b, sa);
    }

    // Context field helpers (12 bytes):
    // 0..2: num_stats (u16)
    // 2..4: summ_freq (u16)  |  2..8: one_state (State)
    // 4..8: stats (u32)      |
    // 8..12: suffix (u32)
    #[inline]
    fn ctx_num_stats(&self, ctx: u32) -> u16 {
        self.read_u16(ctx)
    }
    #[inline]
    fn set_ctx_num_stats(&mut self, ctx: u32, v: u16) {
        self.write_u16(ctx, v);
    }
    #[inline]
    fn ctx_summ_freq(&self, ctx: u32) -> u16 {
        self.read_u16(ctx + 2)
    }
    #[inline]
    fn set_ctx_summ_freq(&mut self, ctx: u32, v: u16) {
        self.write_u16(ctx + 2, v);
    }
    #[inline]
    fn ctx_stats(&self, ctx: u32) -> u32 {
        self.read_u32(ctx + 4)
    }
    #[inline]
    fn set_ctx_stats(&mut self, ctx: u32, v: u32) {
        self.write_u32(ctx + 4, v);
    }
    #[inline]
    fn ctx_one_state_ptr(ctx: u32) -> u32 {
        ctx + 2
    }
    #[inline]
    fn ctx_suffix(&self, ctx: u32) -> u32 {
        self.read_u32(ctx + 8)
    }
    #[inline]
    fn set_ctx_suffix(&mut self, ctx: u32, v: u32) {
        self.write_u32(ctx + 8, v);
    }

    // RAR_MEM_BLK helpers (12 bytes):
    // 0..2: stamp (u16), 2..4: nu (u16), 4..8: next (u32), 8..12: prev (u32)
    #[inline]
    fn blk_stamp(&self, blk: u32) -> u16 {
        self.read_u16(blk)
    }
    #[inline]
    fn set_blk_stamp(&mut self, blk: u32, v: u16) {
        self.write_u16(blk, v);
    }
    #[inline]
    fn blk_nu(&self, blk: u32) -> u16 {
        self.read_u16(blk + 2)
    }
    #[inline]
    fn set_blk_nu(&mut self, blk: u32, v: u16) {
        self.write_u16(blk + 2, v);
    }
    #[inline]
    fn blk_next(&self, blk: u32) -> u32 {
        self.read_u32(blk + 4)
    }
    #[inline]
    fn set_blk_next(&mut self, blk: u32, v: u32) {
        self.write_u32(blk + 4, v);
    }
    #[inline]
    fn blk_prev(&self, blk: u32) -> u32 {
        self.read_u32(blk + 8)
    }
    #[inline]
    fn set_blk_prev(&mut self, blk: u32, v: u32) {
        self.write_u32(blk + 8, v);
    }

    #[inline]
    fn blk_insert_at(&mut self, blk: u32, p: u32) {
        let p_next = self.blk_next(p);
        self.set_blk_prev(blk, p);
        self.set_blk_next(blk, p_next);
        self.set_blk_next(p, blk);
        self.set_blk_prev(p_next, blk);
    }

    #[inline]
    fn blk_remove(&mut self, blk: u32) {
        let prev = self.blk_prev(blk);
        let next = self.blk_next(blk);
        self.set_blk_next(prev, next);
        self.set_blk_prev(next, prev);
    }

    #[inline]
    fn insert_node(&mut self, p: u32, indx: usize) {
        let head = self.free_list[indx];
        self.write_u32(p, head);
        self.free_list[indx] = p;
    }

    #[inline]
    fn remove_node(&mut self, indx: usize) -> u32 {
        let p = self.free_list[indx];
        self.free_list[indx] = self.read_u32(p);
        p
    }

    #[inline]
    fn split_block(&mut self, pv: u32, old_indx: usize, new_indx: usize) {
        let u_diff = (self.indx2units[old_indx] - self.indx2units[new_indx]) as usize;
        let mut p = pv + (self.indx2units[new_indx] as u32) * UNIT_SIZE;
        let mut i = self.units2indx[u_diff - 1] as usize;
        if self.indx2units[i] as usize != u_diff {
            i -= 1;
            self.insert_node(p, i);
            let used = self.indx2units[i] as usize;
            p += (used as u32) * UNIT_SIZE;
            let rem = u_diff - used;
            i = self.units2indx[rem - 1] as usize;
        }
        self.insert_node(p, i);
    }

    fn glue_free_blocks(&mut self) {
        if self.lo_unit != self.hi_unit {
            self.heap[self.lo_unit as usize] = 0;
        }
        self.set_blk_next(S0_OFF, S0_OFF);
        self.set_blk_prev(S0_OFF, S0_OFF);
        for i in 0..N_INDEXES {
            while self.free_list[i] != 0 {
                let p = self.remove_node(i);
                self.blk_insert_at(p, S0_OFF);
                self.set_blk_stamp(p, 0xFFFF);
                self.set_blk_nu(p, self.indx2units[i] as u16);
            }
        }
        let mut p = self.blk_next(S0_OFF);
        while p != S0_OFF {
            loop {
                let nu = self.blk_nu(p);
                let p1 = p + (nu as u32) * UNIT_SIZE;
                if p1 >= self.hi_unit || self.blk_stamp(p1) != 0xFFFF {
                    break;
                }
                let nu1 = self.blk_nu(p1);
                if (nu as u32) + (nu1 as u32) >= 0x10000 {
                    break;
                }
                self.blk_remove(p1);
                self.set_blk_nu(p, nu + nu1);
            }
            p = self.blk_next(p);
        }
        loop {
            let mut blk = self.blk_next(S0_OFF);
            if blk == S0_OFF {
                break;
            }
            self.blk_remove(blk);
            let mut sz = self.blk_nu(blk) as usize;
            while sz > 128 {
                self.insert_node(blk, N_INDEXES - 1);
                sz -= 128;
                blk += 128 * UNIT_SIZE;
            }
            let mut i = self.units2indx[sz - 1] as usize;
            if self.indx2units[i] as usize != sz {
                i -= 1;
                let k = sz - (self.indx2units[i] as usize);
                self.insert_node(blk + ((sz - k) as u32) * UNIT_SIZE, k - 1);
            }
            self.insert_node(blk, i);
        }
    }

    fn alloc_units_rare(&mut self, indx: usize) -> u32 {
        if self.glue_count == 0 {
            self.glue_count = 255;
            self.glue_free_blocks();
            if self.free_list[indx] != 0 {
                return self.remove_node(indx);
            }
        }
        let mut i = indx;
        loop {
            i += 1;
            if i == N_INDEXES {
                self.glue_count -= 1;
                let sz = (self.indx2units[indx] as u32) * UNIT_SIZE;
                if self.fake_units_start > self.p_text && self.fake_units_start - self.p_text > sz {
                    self.fake_units_start -= sz;
                    self.units_start -= sz;
                    return self.units_start;
                }
                return 0;
            }
            if self.free_list[i] != 0 {
                break;
            }
        }
        let ret_val = self.remove_node(i);
        self.split_block(ret_val, i, indx);
        ret_val
    }

    #[inline]
    fn alloc_context(&mut self) -> u32 {
        if self.hi_unit != self.lo_unit {
            self.hi_unit -= UNIT_SIZE;
            return self.hi_unit;
        }
        if self.free_list[0] != 0 {
            return self.remove_node(0);
        }
        self.alloc_units_rare(0)
    }

    #[inline]
    fn alloc_units(&mut self, nu: usize) -> u32 {
        let indx = self.units2indx[nu - 1] as usize;
        if self.free_list[indx] != 0 {
            return self.remove_node(indx);
        }
        let ret_val = self.lo_unit;
        let bytes = (self.indx2units[indx] as u32) * UNIT_SIZE;
        self.lo_unit += bytes;
        if self.lo_unit <= self.hi_unit {
            return ret_val;
        }
        self.lo_unit -= bytes;
        self.alloc_units_rare(indx)
    }

    #[inline]
    fn expand_units(&mut self, old_ptr: u32, old_nu: usize) -> u32 {
        let i0 = self.units2indx[old_nu - 1] as usize;
        let i1 = self.units2indx[old_nu] as usize;
        if i0 == i1 {
            return old_ptr;
        }
        let ptr = self.alloc_units(old_nu + 1);
        if ptr != 0 {
            let bytes = old_nu * (UNIT_SIZE as usize);
            self.heap
                .copy_within(old_ptr as usize..old_ptr as usize + bytes, ptr as usize);
            self.insert_node(old_ptr, i0);
        }
        ptr
    }

    #[inline]
    fn shrink_units(&mut self, old_ptr: u32, old_nu: usize, new_nu: usize) -> u32 {
        let i0 = self.units2indx[old_nu - 1] as usize;
        let i1 = self.units2indx[new_nu - 1] as usize;
        if i0 == i1 {
            return old_ptr;
        }
        if self.free_list[i1] != 0 {
            let ptr = self.remove_node(i1);
            let bytes = new_nu * (UNIT_SIZE as usize);
            self.heap
                .copy_within(old_ptr as usize..old_ptr as usize + bytes, ptr as usize);
            self.insert_node(old_ptr, i0);
            return ptr;
        }
        self.split_block(old_ptr, i0, i1);
        old_ptr
    }

    #[inline]
    fn free_units(&mut self, ptr: u32, old_nu: usize) {
        let indx = self.units2indx[old_nu - 1] as usize;
        self.insert_node(ptr, indx);
    }

    #[inline]
    fn valid_ptr(&self, ptr: u32) -> bool {
        ptr > self.p_text && ptr <= self.heap_end
    }

    #[inline]
    fn is_materialized_context(&self, ptr: u32) -> bool {
        ptr > self.p_text
    }

    #[inline]
    fn read_text_byte(&self, off: u32) -> Option<u8> {
        self.heap.get(off as usize).copied()
    }

    /// Append a decoded symbol into the text area and return the next text cursor
    /// (the up-branch successor), or `None` if the text region hit `fake_units_start`.
    #[inline]
    fn push_text_symbol(&mut self, sym: u8) -> Option<u32> {
        let text_pos = self.p_text;
        self.heap[text_pos as usize] = sym;
        self.p_text = text_pos + 1;
        if self.p_text >= self.fake_units_start {
            None
        } else {
            Some(self.p_text)
        }
    }

    #[inline]
    fn rewind_text_symbol(&mut self) {
        self.p_text -= 1;
    }

    #[cfg(test)]
    #[inline]
    fn stats_snapshot(&self) -> (u8, u32) {
        (self.glue_count, self.p_text)
    }
}

/// Stateful RAR 2.9 / 3.x / 4.x PPMd Variant H decoder.
pub(crate) struct ModelPpm {
    coder: RangeCoder,
    sub_alloc: SubAllocator,
    min_context: u32,
    max_context: u32,
    found_state: u32,
    num_masked: i32,
    init_esc: i32,
    order_fall: i32,
    max_order: i32,
    run_length: i32,
    init_rl: i32,
    char_mask: [u8; 256],
    ns2indx: [u8; 256],
    ns2bs_indx: [u8; 256],
    hb2flag: [u8; 256],
    esc_count: u8,
    prev_success: u8,
    hi_bits_flag: u8,
    bin_summ: [[u16; 64]; 128],
    see2_cont: [[See2Context; 16]; 25],
    dummy_see2_cont: See2Context,
}

impl Default for ModelPpm {
    fn default() -> Self {
        Self::new()
    }
}

impl ModelPpm {
    pub(crate) fn new() -> Self {
        let mut ns2bs_indx = [0u8; 256];
        ns2bs_indx[0] = 0;
        ns2bs_indx[1] = 2;
        ns2bs_indx[2..11].fill(4);
        ns2bs_indx[11..256].fill(6);

        let mut ns2indx = [0u8; 256];
        ns2indx[0] = 0;
        ns2indx[1] = 1;
        ns2indx[2] = 2;
        let mut m = 3u8;
        let mut k = 1usize;
        let mut step = 1usize;
        for slot in ns2indx.iter_mut().skip(3) {
            *slot = m;
            k -= 1;
            if k == 0 {
                step += 1;
                k = step;
                m += 1;
            }
        }

        let mut hb2flag = [0u8; 256];
        hb2flag[0x40..256].fill(0x08);

        let dummy_see2_cont = See2Context::dummy();

        Self {
            coder: RangeCoder::default(),
            sub_alloc: SubAllocator::new(),
            min_context: 0,
            max_context: 0,
            found_state: 0,
            num_masked: 0,
            init_esc: 0,
            order_fall: 0,
            max_order: 0,
            run_length: 0,
            init_rl: 0,
            char_mask: [0; 256],
            ns2indx,
            ns2bs_indx,
            hb2flag,
            esc_count: 1,
            prev_success: 0,
            hi_bits_flag: 0,
            bin_summ: [[0; 64]; 128],
            see2_cont: [[See2Context::default(); 16]; 25],
            dummy_see2_cont,
        }
    }

    pub(crate) fn cleanup(&mut self) {
        self.sub_alloc.stop_sub_allocator();
        self.min_context = 0;
        self.max_context = 0;
        self.found_state = 0;
    }

    /// Initialize PPMd-H decoding from the header byte (`max_order_byte`, bit 7 already confirmed 1)
    /// and subsequent stream bytes.
    /// A symbol can escape through every suffix context, normalizing once per
    /// context (including the root). Each normalization shifts a nonzero u32
    /// interval by whole bytes, at most four times before it fills or fails.
    pub(crate) fn symbol_lookahead(&self) -> usize {
        (self.max_order as usize + 1) * 4
    }

    pub(crate) fn decode_init<B: BitSource>(
        &mut self,
        br: &mut B,
        max_order_byte: u8,
        esc_char: &mut u8,
    ) -> Result<()> {
        let reset = (max_order_byte & 0x20) != 0;
        let max_mb = if reset {
            br.read_bits(8)? as usize
        } else {
            if self.sub_alloc.allocated_memory() == 0 {
                return Err(NzbError::Archive(
                    "RAR4 PPMd continuation without initialized model".into(),
                ));
            }
            0
        };
        // A split header can suspend on any of the four range seed bytes.
        // Commit neither the escape character nor the coder until all arrive.
        let escape = if (max_order_byte & 0x40) != 0 {
            br.read_bits(8)? as u8
        } else {
            *esc_char
        };
        let mut coder = RangeCoder::default();
        coder.init_decoder(br)?;
        self.coder = coder;
        *esc_char = escape;
        if reset {
            let mut order = ((max_order_byte & 0x1F) as i32) + 1;
            if order > 16 {
                order = 16 + (order - 16) * 3;
            }
            if order == 1 {
                self.cleanup();
                return Err(NzbError::Archive("Invalid RAR4 PPMd max order 1".into()));
            }
            self.sub_alloc.start_sub_allocator(max_mb + 1)?;
            self.start_model_rare(order);
        }
        if self.min_context == 0 {
            return Err(NzbError::Archive(
                "RAR4 PPMd failed to initialize model".into(),
            ));
        }
        Ok(())
    }

    fn start_model_rare(&mut self, max_order: i32) {
        self.esc_count = 1;
        self.max_order = max_order;
        self.restart_model_rare();
    }

    fn restart_model_rare(&mut self) {
        self.char_mask = [0; 256];
        self.sub_alloc.init_sub_allocator();
        self.init_rl = -(self.max_order.min(12)) - 1;
        let ctx = self.sub_alloc.alloc_context();
        self.min_context = ctx;
        self.max_context = ctx;
        self.sub_alloc.set_ctx_suffix(ctx, 0);
        self.order_fall = self.max_order;
        self.sub_alloc.set_ctx_num_stats(ctx, 256);
        self.sub_alloc.set_ctx_summ_freq(ctx, 257);
        let stats = self.sub_alloc.alloc_units(256 / 2);
        self.sub_alloc.set_ctx_stats(ctx, stats);
        self.found_state = stats;
        self.run_length = self.init_rl;
        self.prev_success = 0;
        for i in 0..256u32 {
            self.sub_alloc.write_state(
                stats + i * STATE_SIZE,
                State {
                    symbol: i as u8,
                    freq: 1,
                    successor: 0,
                },
            );
        }
        for (i, row) in self.bin_summ.iter_mut().enumerate() {
            let denom = (i as u32) + 2;
            for (k, &init_esc) in INIT_BIN_ESC.iter().enumerate() {
                let val = (BIN_SCALE - (init_esc as u32) / denom) as u16;
                let mut m = 0usize;
                while m < 64 {
                    row[k + m] = val;
                    m += 8;
                }
            }
        }
        for (i, row) in self.see2_cont.iter_mut().enumerate() {
            let init_val = (5 * i + 10) as u32;
            for ctx_slot in row.iter_mut() {
                ctx_slot.init(init_val);
            }
        }
    }

    #[inline]
    fn clear_mask(&mut self) {
        self.esc_count = 1;
        self.char_mask = [0; 256];
    }

    /// Decode one byte (`0..=255`) from the PPMd-H stream, or `-1` on invalid context/EOF.
    pub(crate) fn decode_char<B: BitSource>(&mut self, br: &mut B) -> Result<i32> {
        if !self.sub_alloc.valid_ptr(self.min_context) {
            return Ok(-1);
        }
        let num_stats = self.sub_alloc.ctx_num_stats(self.min_context);
        if num_stats != 1 {
            let stats = self.sub_alloc.ctx_stats(self.min_context);
            if !self.sub_alloc.valid_ptr(stats) {
                return Ok(-1);
            }
            if !self.decode_symbol1() {
                return Ok(-1);
            }
        } else if !self.decode_bin_symbol() {
            return Ok(-1);
        }

        while self.found_state == 0 {
            self.coder.normalize(br)?;
            loop {
                self.order_fall += 1;
                self.min_context = self.sub_alloc.ctx_suffix(self.min_context);
                if !self.sub_alloc.valid_ptr(self.min_context) {
                    return Ok(-1);
                }
                if self.sub_alloc.ctx_num_stats(self.min_context) as i32 != self.num_masked {
                    break;
                }
            }
            if !self.decode_symbol2() {
                return Ok(-1);
            }
        }

        let fs = self.sub_alloc.read_state(self.found_state);
        let symbol = fs.symbol as i32;
        if self.order_fall == 0 && self.sub_alloc.is_materialized_context(fs.successor) {
            self.min_context = fs.successor;
            self.max_context = fs.successor;
        } else {
            self.update_model();
            if self.esc_count == 0 {
                self.clear_mask();
            }
        }
        self.coder.normalize(br)?;
        Ok(symbol)
    }

    fn decode_bin_symbol(&mut self) -> bool {
        let rs_ptr = SubAllocator::ctx_one_state_ptr(self.min_context);
        let mut rs = self.sub_alloc.read_state(rs_ptr);
        if rs.freq == 0 || rs.freq > 128 {
            return false;
        }
        let suffix = self.sub_alloc.ctx_suffix(self.min_context);
        if !self.sub_alloc.valid_ptr(suffix) {
            return false;
        }
        let suff_ns = self.sub_alloc.ctx_num_stats(suffix);
        if suff_ns == 0 || suff_ns > 256 {
            return false;
        }
        let prev_sym = if self.found_state != 0 {
            self.sub_alloc.read_state(self.found_state).symbol as usize
        } else {
            0
        };
        self.hi_bits_flag = self.hb2flag[prev_sym];
        let col = (self.prev_success as usize)
            + (self.ns2bs_indx[(suff_ns - 1) as usize] as usize)
            + (self.hi_bits_flag as usize)
            + 2 * (self.hb2flag[rs.symbol as usize] as usize)
            + (((self.run_length >> 26) & 0x20) as usize);
        let row = (rs.freq - 1) as usize;
        let bs = self.bin_summ[row][col];
        let Some(count) = self.coder.get_current_shift_count(TOT_BITS) else {
            return false;
        };
        let mean = (((bs as u32) + (1 << (PERIOD_BITS - 2))) >> PERIOD_BITS) as u16;
        if count < bs as u32 {
            self.found_state = rs_ptr;
            if rs.freq < 128 {
                rs.freq += 1;
                self.sub_alloc.write_state(rs_ptr, rs);
            }
            self.coder.decode_subrange(0, bs as u32);
            self.bin_summ[row][col] = bs.wrapping_add(INTERVAL).wrapping_sub(mean);
            self.prev_success = 1;
            self.run_length += 1;
        } else {
            let new_bs = bs.wrapping_sub(mean);
            self.bin_summ[row][col] = new_bs;
            self.coder.decode_subrange(bs as u32, BIN_SCALE);
            self.init_esc = EXP_ESCAPE[(new_bs >> 10) as usize] as i32;
            self.num_masked = 1;
            self.char_mask[rs.symbol as usize] = self.esc_count;
            self.prev_success = 0;
            self.found_state = 0;
        }
        true
    }

    fn decode_symbol1(&mut self) -> bool {
        let ctx = self.min_context;
        let num_stats = self.sub_alloc.ctx_num_stats(ctx) as usize;
        if num_stats == 0 || num_stats > 256 {
            return false;
        }
        let summ_freq = self.sub_alloc.ctx_summ_freq(ctx);
        let stats = self.sub_alloc.ctx_stats(ctx);
        let scale = summ_freq as u32;
        let Some(count) = self.coder.current_count(scale) else {
            return false;
        };
        if count >= scale {
            return false;
        }
        let mut p = stats;
        let mut s = self.sub_alloc.read_state(p);
        let mut hi_cnt = s.freq as u32;
        if count < hi_cnt {
            self.prev_success = u8::from(2 * hi_cnt > scale);
            self.run_length += self.prev_success as i32;
            self.coder.decode_subrange(0, hi_cnt);
            self.found_state = p;
            let new_freq = s.freq.wrapping_add(4);
            s.freq = new_freq;
            self.sub_alloc.write_state(p, s);
            self.sub_alloc
                .set_ctx_summ_freq(ctx, summ_freq.wrapping_add(4));
            if new_freq > MAX_FREQ {
                self.rescale();
            }
            return true;
        }
        if self.found_state == 0 {
            return false;
        }
        self.prev_success = 0;
        let mut i = num_stats - 1;
        loop {
            p += STATE_SIZE;
            s = self.sub_alloc.read_state(p);
            hi_cnt += s.freq as u32;
            if hi_cnt > count {
                break;
            }
            i -= 1;
            if i == 0 {
                let prev_sym = self.sub_alloc.read_state(self.found_state).symbol as usize;
                self.hi_bits_flag = self.hb2flag[prev_sym];
                self.char_mask[s.symbol as usize] = self.esc_count;
                self.num_masked = num_stats as i32;
                self.found_state = 0;
                for _ in 0..(num_stats - 1) {
                    p -= STATE_SIZE;
                    let sym = self.sub_alloc.read_state(p).symbol as usize;
                    self.char_mask[sym] = self.esc_count;
                }
                self.coder.decode_subrange(hi_cnt, scale);
                return true;
            }
        }
        self.coder.decode_subrange(hi_cnt - (s.freq as u32), hi_cnt);
        self.update1(p);
        true
    }

    #[inline]
    fn update1(&mut self, mut p: u32) {
        let ctx = self.min_context;
        self.found_state = p;
        let mut sp = self.sub_alloc.read_state(p);
        sp.freq = sp.freq.wrapping_add(4);
        self.sub_alloc.write_state(p, sp);
        let sf = self.sub_alloc.ctx_summ_freq(ctx);
        self.sub_alloc.set_ctx_summ_freq(ctx, sf.wrapping_add(4));
        let prev = p - STATE_SIZE;
        let sp_prev = self.sub_alloc.read_state(prev);
        if sp.freq > sp_prev.freq {
            self.sub_alloc.swap_states(p, prev);
            p = prev;
            self.found_state = p;
            if sp.freq > MAX_FREQ {
                self.rescale();
            }
        }
    }

    fn decode_symbol2(&mut self) -> bool {
        let ctx = self.min_context;
        let num_stats = self.sub_alloc.ctx_num_stats(ctx) as i32;
        if num_stats <= self.num_masked || num_stats > 256 {
            return false;
        }
        let diff = num_stats - self.num_masked;
        let (esc_scale, see2_idx) = self.make_esc_freq2(diff);

        let stats = self.sub_alloc.ctx_stats(ctx);
        if !self.sub_alloc.valid_ptr(stats) {
            return false;
        }
        let stats_end = stats + (num_stats as u32) * STATE_SIZE;
        let mut ps = [0u32; 256];
        let mut ps_len = 0usize;
        let mut p = stats;
        let mut hi_cnt = 0u32;
        for _ in 0..diff {
            while p < stats_end
                && self.char_mask[self.sub_alloc.read_state(p).symbol as usize] == self.esc_count
            {
                p += STATE_SIZE;
            }
            if p >= stats_end {
                return false;
            }
            hi_cnt += self.sub_alloc.read_state(p).freq as u32;
            ps[ps_len] = p;
            ps_len += 1;
            p += STATE_SIZE;
        }

        let scale = esc_scale + hi_cnt;
        let Some(count) = self.coder.current_count(scale) else {
            return false;
        };
        if count >= scale {
            return false;
        }

        if count < hi_cnt {
            let mut acc = 0u32;
            let mut chosen = ps[0];
            let mut chosen_low = 0u32;
            let mut chosen_high = 0u32;
            for &cand in &ps[..ps_len] {
                let freq = self.sub_alloc.read_state(cand).freq as u32;
                acc += freq;
                if acc > count {
                    chosen = cand;
                    chosen_high = acc;
                    chosen_low = acc - freq;
                    break;
                }
            }
            self.coder.decode_subrange(chosen_low, chosen_high);
            if let Some((r, c)) = see2_idx {
                self.see2_cont[r][c].update();
            } else {
                self.dummy_see2_cont.update();
            }
            self.update2(chosen);
        } else {
            self.coder.decode_subrange(hi_cnt, scale);
            for &cand in &ps[..ps_len] {
                let sym = self.sub_alloc.read_state(cand).symbol as usize;
                self.char_mask[sym] = self.esc_count;
            }
            if let Some((r, c)) = see2_idx {
                self.see2_cont[r][c].record_escape(scale);
            } else {
                self.dummy_see2_cont.record_escape(scale);
            }
            self.num_masked = num_stats;
        }
        true
    }

    #[inline]
    fn make_esc_freq2(&mut self, diff: i32) -> (u32, Option<(usize, usize)>) {
        let ctx = self.min_context;
        let num_stats = self.sub_alloc.ctx_num_stats(ctx) as i32;
        if num_stats != 256 {
            let suffix = self.sub_alloc.ctx_suffix(ctx);
            let suff_stats = if self.sub_alloc.valid_ptr(suffix) {
                self.sub_alloc.ctx_num_stats(suffix) as i32
            } else {
                0
            };
            let summ_freq = self.sub_alloc.ctx_summ_freq(ctx) as i32;
            let row = self.ns2indx[(diff - 1) as usize] as usize;
            let col = usize::from(diff < suff_stats - num_stats)
                + 2 * usize::from(summ_freq < 11 * num_stats)
                + 4 * usize::from(self.num_masked > diff)
                + (self.hi_bits_flag as usize);
            let esc_scale = self.see2_cont[row][col].get_mean();
            (esc_scale, Some((row, col)))
        } else {
            (1, None)
        }
    }

    #[inline]
    fn update2(&mut self, p: u32) {
        let ctx = self.min_context;
        self.found_state = p;
        let mut s = self.sub_alloc.read_state(p);
        s.freq = s.freq.wrapping_add(4);
        self.sub_alloc.write_state(p, s);
        let sf = self.sub_alloc.ctx_summ_freq(ctx);
        self.sub_alloc.set_ctx_summ_freq(ctx, sf.wrapping_add(4));
        if s.freq > MAX_FREQ {
            self.rescale();
        }
        self.esc_count = self.esc_count.wrapping_add(1);
        self.run_length = self.init_rl;
    }

    fn rescale(&mut self) {
        let ctx = self.min_context;
        let old_ns = self.sub_alloc.ctx_num_stats(ctx) as usize;
        let stats = self.sub_alloc.ctx_stats(ctx);
        let mut p = self.found_state;
        while p != stats {
            self.sub_alloc.swap_states(p, p - STATE_SIZE);
            p -= STATE_SIZE;
        }
        let mut s0 = self.sub_alloc.read_state(stats);
        s0.freq = s0.freq.wrapping_add(4);
        let mut summ_freq = self.sub_alloc.ctx_summ_freq(ctx).wrapping_add(4);
        let mut esc_freq = (summ_freq as i32) - (s0.freq as i32);
        let adder = i32::from(self.order_fall != 0);
        s0.freq = (((s0.freq as i32) + adder) >> 1) as u8;
        self.sub_alloc.write_state(stats, s0);
        summ_freq = s0.freq as u16;

        let mut p = stats;
        for _ in 1..old_ns {
            p += STATE_SIZE;
            let mut cur = self.sub_alloc.read_state(p);
            esc_freq -= cur.freq as i32;
            cur.freq = (((cur.freq as i32) + adder) >> 1) as u8;
            self.sub_alloc.write_state(p, cur);
            summ_freq = summ_freq.wrapping_add(cur.freq as u16);
            let prev = self.sub_alloc.read_state(p - STATE_SIZE);
            if cur.freq > prev.freq {
                let tmp = cur;
                let mut p1 = p;
                loop {
                    let s_prev = self.sub_alloc.read_state(p1 - STATE_SIZE);
                    self.sub_alloc.write_state(p1, s_prev);
                    p1 -= STATE_SIZE;
                    if p1 == stats || tmp.freq <= self.sub_alloc.read_state(p1 - STATE_SIZE).freq {
                        break;
                    }
                }
                self.sub_alloc.write_state(p1, tmp);
            }
        }

        let mut num_stats = old_ns;
        if self.sub_alloc.read_state(p).freq == 0 {
            let mut zeros = 0usize;
            loop {
                zeros += 1;
                p -= STATE_SIZE;
                if p < stats || self.sub_alloc.read_state(p).freq != 0 {
                    break;
                }
            }
            esc_freq += zeros as i32;
            num_stats -= zeros;
            self.sub_alloc.set_ctx_num_stats(ctx, num_stats as u16);
            if num_stats == 1 {
                let mut tmp = self.sub_alloc.read_state(stats);
                loop {
                    tmp.freq -= tmp.freq >> 1;
                    esc_freq >>= 1;
                    if esc_freq <= 1 {
                        break;
                    }
                }
                self.sub_alloc.free_units(stats, (old_ns + 1) >> 1);
                let one_ptr = SubAllocator::ctx_one_state_ptr(ctx);
                self.sub_alloc.write_state(one_ptr, tmp);
                self.found_state = one_ptr;
                return;
            }
        }
        esc_freq -= esc_freq >> 1;
        summ_freq = summ_freq.wrapping_add(esc_freq as u16);
        self.sub_alloc.set_ctx_summ_freq(ctx, summ_freq);
        let n0 = (old_ns + 1) >> 1;
        let n1 = (num_stats + 1) >> 1;
        let final_stats = if n0 != n1 {
            let shrunk = self.sub_alloc.shrink_units(stats, n0, n1);
            self.sub_alloc.set_ctx_stats(ctx, shrunk);
            shrunk
        } else {
            stats
        };
        self.found_state = final_stats;
    }

    fn create_child(&mut self, parent_ctx: u32, p_stats: u32, first_state: State) -> u32 {
        let pc = self.sub_alloc.alloc_context();
        if pc != 0 {
            self.sub_alloc.set_ctx_num_stats(pc, 1);
            self.sub_alloc
                .write_state(SubAllocator::ctx_one_state_ptr(pc), first_state);
            self.sub_alloc.set_ctx_suffix(pc, parent_ctx);
            let mut ps = self.sub_alloc.read_state(p_stats);
            ps.successor = pc;
            self.sub_alloc.write_state(p_stats, ps);
        }
        pc
    }

    fn create_successors(&mut self, skip: bool, p1: u32) -> u32 {
        let fs = self.sub_alloc.read_state(self.found_state);
        let up_branch = fs.successor;
        let mut pc = self.min_context;
        let mut ps = [0u32; MAX_O + 2];
        let mut ps_len = 0usize;

        if !skip {
            ps[ps_len] = self.found_state;
            ps_len += 1;
            if self.sub_alloc.ctx_suffix(pc) == 0 {
                // Skip loop directly to child creation.
                return self.finish_create_successors(pc, up_branch, &ps[..ps_len]);
            }
        }

        let mut p_init = p1;
        loop {
            let p = if p_init != 0 {
                let tmp = p_init;
                p_init = 0;
                pc = self.sub_alloc.ctx_suffix(pc);
                tmp
            } else {
                pc = self.sub_alloc.ctx_suffix(pc);
                if !self.sub_alloc.valid_ptr(pc) {
                    return 0;
                }
                if self.sub_alloc.ctx_num_stats(pc) != 1 {
                    let mut scan = self.sub_alloc.ctx_stats(pc);
                    let ns = self.sub_alloc.ctx_num_stats(pc) as u32;
                    let end = scan + ns * STATE_SIZE;
                    while scan < end && self.sub_alloc.read_state(scan).symbol != fs.symbol {
                        scan += STATE_SIZE;
                    }
                    if scan >= end {
                        return 0;
                    }
                    scan
                } else {
                    SubAllocator::ctx_one_state_ptr(pc)
                }
            };

            let succ = self.sub_alloc.read_state(p).successor;
            if succ != up_branch {
                pc = succ;
                break;
            }
            if ps_len >= ps.len() {
                return 0;
            }
            ps[ps_len] = p;
            ps_len += 1;
            if self.sub_alloc.ctx_suffix(pc) == 0 {
                break;
            }
        }

        self.finish_create_successors(pc, up_branch, &ps[..ps_len])
    }

    fn finish_create_successors(&mut self, mut pc: u32, up_branch: u32, ps: &[u32]) -> u32 {
        if ps.is_empty() {
            return pc;
        }
        let Some(up_sym) = self.sub_alloc.read_text_byte(up_branch) else {
            return 0;
        };
        let up_succ = up_branch + 1;
        let up_freq = if self.sub_alloc.ctx_num_stats(pc) != 1 {
            if !self.sub_alloc.is_materialized_context(pc) {
                return 0;
            }
            let mut scan = self.sub_alloc.ctx_stats(pc);
            let ns = self.sub_alloc.ctx_num_stats(pc) as u32;
            let end = scan + ns * STATE_SIZE;
            while scan < end && self.sub_alloc.read_state(scan).symbol != up_sym {
                scan += STATE_SIZE;
            }
            if scan >= end {
                return 0;
            }
            let cf = (self.sub_alloc.read_state(scan).freq as u32).saturating_sub(1);
            let s0 = (self.sub_alloc.ctx_summ_freq(pc) as u32)
                .saturating_sub(ns)
                .saturating_sub(cf);
            let add = if 2 * cf <= s0 {
                u32::from(5 * cf > s0)
            } else if s0 == 0 {
                1
            } else {
                (2 * cf + 3 * s0 - 1) / (2 * s0)
            };
            (1 + add) as u8
        } else {
            self.sub_alloc
                .read_state(SubAllocator::ctx_one_state_ptr(pc))
                .freq
        };

        let up_state = State {
            symbol: up_sym,
            freq: up_freq,
            successor: up_succ,
        };
        for &p_stat in ps.iter().rev() {
            pc = self.create_child(pc, p_stat, up_state);
            if pc == 0 {
                return 0;
            }
        }
        pc
    }

    fn update_model(&mut self) {
        let mut fs = self.sub_alloc.read_state(self.found_state);
        let mut p = 0u32;

        let min_suffix = self.sub_alloc.ctx_suffix(self.min_context);
        if fs.freq < MAX_FREQ / 4 && min_suffix != 0 {
            let pc = min_suffix;
            if self.sub_alloc.ctx_num_stats(pc) != 1 {
                let stats = self.sub_alloc.ctx_stats(pc);
                let ns = self.sub_alloc.ctx_num_stats(pc) as u32;
                let mut scan = stats;
                if self.sub_alloc.read_state(scan).symbol != fs.symbol {
                    let end = stats + ns * STATE_SIZE;
                    while scan < end && self.sub_alloc.read_state(scan).symbol != fs.symbol {
                        scan += STATE_SIZE;
                    }
                    if scan >= end {
                        self.restart_model_rare();
                        self.esc_count = 0;
                        return;
                    }
                    let cur = self.sub_alloc.read_state(scan);
                    let prev = self.sub_alloc.read_state(scan - STATE_SIZE);
                    if cur.freq >= prev.freq {
                        self.sub_alloc.swap_states(scan, scan - STATE_SIZE);
                        scan -= STATE_SIZE;
                    }
                }
                p = scan;
                let mut sp = self.sub_alloc.read_state(p);
                if sp.freq < MAX_FREQ - 9 {
                    sp.freq += 2;
                    self.sub_alloc.write_state(p, sp);
                    let sf = self.sub_alloc.ctx_summ_freq(pc);
                    self.sub_alloc.set_ctx_summ_freq(pc, sf.wrapping_add(2));
                }
            } else {
                p = SubAllocator::ctx_one_state_ptr(pc);
                let mut sp = self.sub_alloc.read_state(p);
                if sp.freq < 32 {
                    sp.freq += 1;
                    self.sub_alloc.write_state(p, sp);
                }
            }
        }

        if self.order_fall == 0 {
            let next = self.create_successors(true, p);
            let mut cur_fs = self.sub_alloc.read_state(self.found_state);
            cur_fs.successor = next;
            self.sub_alloc.write_state(self.found_state, cur_fs);
            self.min_context = next;
            self.max_context = next;
            if next == 0 {
                self.restart_model_rare();
                self.esc_count = 0;
            }
            return;
        }

        let Some(mut successor) = self.sub_alloc.push_text_symbol(fs.symbol) else {
            self.restart_model_rare();
            self.esc_count = 0;
            return;
        };

        if fs.successor != 0 {
            if !self.sub_alloc.is_materialized_context(fs.successor) {
                fs.successor = self.create_successors(false, p);
                if fs.successor == 0 {
                    self.restart_model_rare();
                    self.esc_count = 0;
                    return;
                }
            }
            self.order_fall -= 1;
            if self.order_fall == 0 {
                successor = fs.successor;
                if self.max_context != self.min_context {
                    self.sub_alloc.rewind_text_symbol();
                }
            }
        } else {
            let mut cur_fs = self.sub_alloc.read_state(self.found_state);
            cur_fs.successor = successor;
            self.sub_alloc.write_state(self.found_state, cur_fs);
            fs.successor = self.min_context;
        }

        let ns = self.sub_alloc.ctx_num_stats(self.min_context) as u32;
        let s0 = (self.sub_alloc.ctx_summ_freq(self.min_context) as u32)
            .wrapping_sub(ns)
            .wrapping_sub((fs.freq as u32).wrapping_sub(1));

        let mut pc = self.max_context;
        while pc != self.min_context {
            let ns1 = self.sub_alloc.ctx_num_stats(pc) as u32;
            if ns1 != 1 {
                if (ns1 & 1) == 0 {
                    let old_stats = self.sub_alloc.ctx_stats(pc);
                    let new_stats = self.sub_alloc.expand_units(old_stats, (ns1 >> 1) as usize);
                    if new_stats == 0 {
                        self.restart_model_rare();
                        self.esc_count = 0;
                        return;
                    }
                    self.sub_alloc.set_ctx_stats(pc, new_stats);
                }
                let mut sf = self.sub_alloc.ctx_summ_freq(pc);
                let add = u16::from(2 * ns1 < ns)
                    + 2 * u16::from(4 * ns1 <= ns && (sf as u32) <= 8 * ns1);
                sf = sf.wrapping_add(add);
                self.sub_alloc.set_ctx_summ_freq(pc, sf);
            } else {
                let new_stats = self.sub_alloc.alloc_units(1);
                if new_stats == 0 {
                    self.restart_model_rare();
                    self.esc_count = 0;
                    return;
                }
                let mut st = self
                    .sub_alloc
                    .read_state(SubAllocator::ctx_one_state_ptr(pc));
                if st.freq < MAX_FREQ / 4 - 1 {
                    st.freq += st.freq;
                } else {
                    st.freq = MAX_FREQ - 4;
                }
                self.sub_alloc.write_state(new_stats, st);
                self.sub_alloc.set_ctx_stats(pc, new_stats);
                let sf = (st.freq as u16)
                    .wrapping_add(self.init_esc as u16)
                    .wrapping_add(u16::from(ns > 3));
                self.sub_alloc.set_ctx_summ_freq(pc, sf);
            }

            let pc_sf = self.sub_alloc.ctx_summ_freq(pc) as u32;
            let cf = 2 * (fs.freq as u32) * (pc_sf + 6);
            let sf = s0.wrapping_add(pc_sf);
            let new_freq = if cf < 6 * sf {
                let f = 1 + u32::from(cf > sf) + u32::from(cf >= 4 * sf);
                self.sub_alloc
                    .set_ctx_summ_freq(pc, (pc_sf as u16).wrapping_add(3));
                f as u8
            } else {
                let f = 4
                    + u32::from(cf >= 9 * sf)
                    + u32::from(cf >= 12 * sf)
                    + u32::from(cf >= 15 * sf);
                self.sub_alloc
                    .set_ctx_summ_freq(pc, (pc_sf as u16).wrapping_add(f as u16));
                f as u8
            };
            let dst = self.sub_alloc.ctx_stats(pc) + ns1 * STATE_SIZE;
            self.sub_alloc.write_state(
                dst,
                State {
                    symbol: fs.symbol,
                    freq: new_freq,
                    successor,
                },
            );
            self.sub_alloc.set_ctx_num_stats(pc, (ns1 + 1) as u16);

            pc = self.sub_alloc.ctx_suffix(pc);
        }

        self.max_context = fs.successor;
        self.min_context = fs.successor;
    }
}

#[cfg(test)]
pub(crate) struct PpmTestEncoder {
    model: ModelPpm,
    low: u32,
    range: u32,
    out: Vec<u8>,
    pub(crate) restart_count: usize,
    pub(crate) glue_count: usize,
    pub(crate) rescale_count: usize,
}

#[cfg(test)]
impl PpmTestEncoder {
    pub(crate) fn new() -> Self {
        Self {
            model: ModelPpm::new(),
            low: 0,
            range: 0xFFFF_FFFF,
            out: Vec::new(),
            restart_count: 0,
            glue_count: 0,
            rescale_count: 0,
        }
    }

    /// Begin a new PPMd block header (with `reset = true`, `max_mb` in 0..=255 -> `max_mb + 1` MiB).
    pub(crate) fn start_block(
        &mut self,
        reset: bool,
        order_code: u8,
        max_mb: u8,
        new_esc_char: Option<u8>,
    ) {
        let mut hdr = 0x80u8 | (order_code & 0x1F);
        if reset {
            hdr |= 0x20;
        }
        if new_esc_char.is_some() {
            hdr |= 0x40;
        }
        self.out.push(hdr);
        if reset {
            self.out.push(max_mb);
        }
        if let Some(esc) = new_esc_char {
            self.out.push(esc);
        }
        self.low = 0;
        self.range = 0xFFFF_FFFF;
        if reset {
            let mut order = ((order_code & 0x1F) as i32) + 1;
            if order > 16 {
                order = 16 + (order - 16) * 3;
            }
            self.model
                .sub_alloc
                .start_sub_allocator(max_mb as usize + 1)
                .unwrap();
            self.model.start_model_rare(order);
        }
    }

    fn normalize(&mut self) {
        while (self.low ^ self.low.wrapping_add(self.range)) < TOP
            || (self.range < BOT && {
                self.range = 0u32.wrapping_sub(self.low) & (BOT - 1);
                true
            })
        {
            self.out.push((self.low >> 24) as u8);
            self.range <<= 8;
            self.low <<= 8;
        }
    }

    fn encode_range(&mut self, low_cnt: u32, high_cnt: u32, scale: u32) {
        self.range /= scale;
        self.low = self.low.wrapping_add(self.range.wrapping_mul(low_cnt));
        self.range = self.range.wrapping_mul(high_cnt - low_cnt);
        self.normalize();
    }

    fn encode_shift(&mut self, low_cnt: u32, high_cnt: u32, shift: u32) {
        self.range >>= shift;
        self.low = self.low.wrapping_add(self.range.wrapping_mul(low_cnt));
        self.range = self.range.wrapping_mul(high_cnt - low_cnt);
        self.normalize();
    }

    /// Encode one raw PPMd symbol (`0..=255`).
    pub(crate) fn encode_char(&mut self, sym: u8) {
        let num_stats = self.model.sub_alloc.ctx_num_stats(self.model.min_context);
        if num_stats != 1 {
            self.encode_symbol1(sym);
        } else {
            self.encode_bin_symbol(sym);
        }
        while self.model.found_state == 0 {
            loop {
                self.model.order_fall += 1;
                self.model.min_context = self.model.sub_alloc.ctx_suffix(self.model.min_context);
                if self.model.sub_alloc.ctx_num_stats(self.model.min_context) as i32
                    != self.model.num_masked
                {
                    break;
                }
            }
            self.encode_symbol2(sym);
        }
        let fs = self.model.sub_alloc.read_state(self.model.found_state);
        if self.model.order_fall == 0 && self.model.sub_alloc.is_materialized_context(fs.successor)
        {
            self.model.min_context = fs.successor;
            self.model.max_context = fs.successor;
        } else {
            let (prev_glue, prev_ptext) = self.model.sub_alloc.stats_snapshot();
            self.model.update_model();
            let (cur_glue, cur_ptext) = self.model.sub_alloc.stats_snapshot();
            if cur_ptext < prev_ptext {
                self.restart_count += 1;
            }
            if cur_glue > prev_glue {
                self.glue_count += 1;
            }
            if self.model.esc_count == 0 {
                self.model.clear_mask();
            }
        }
    }

    fn encode_bin_symbol(&mut self, sym: u8) {
        let rs_ptr = SubAllocator::ctx_one_state_ptr(self.model.min_context);
        let mut rs = self.model.sub_alloc.read_state(rs_ptr);
        let suffix = self.model.sub_alloc.ctx_suffix(self.model.min_context);
        let suff_ns = self.model.sub_alloc.ctx_num_stats(suffix);
        let prev_sym = self
            .model
            .sub_alloc
            .read_state(self.model.found_state)
            .symbol as usize;
        self.model.hi_bits_flag = self.model.hb2flag[prev_sym];
        let col = (self.model.prev_success as usize)
            + (self.model.ns2bs_indx[(suff_ns - 1) as usize] as usize)
            + (self.model.hi_bits_flag as usize)
            + 2 * (self.model.hb2flag[rs.symbol as usize] as usize)
            + (((self.model.run_length >> 26) & 0x20) as usize);
        let row = (rs.freq - 1) as usize;
        let bs = self.model.bin_summ[row][col];
        let mean = (((bs as u32) + (1 << (PERIOD_BITS - 2))) >> PERIOD_BITS) as u16;
        if rs.symbol == sym {
            self.model.found_state = rs_ptr;
            if rs.freq < 128 {
                rs.freq += 1;
                self.model.sub_alloc.write_state(rs_ptr, rs);
            }
            self.encode_shift(0, bs as u32, TOT_BITS);
            self.model.bin_summ[row][col] = bs.wrapping_add(INTERVAL).wrapping_sub(mean);
            self.model.prev_success = 1;
            self.model.run_length += 1;
        } else {
            self.encode_shift(bs as u32, BIN_SCALE, TOT_BITS);
            let new_bs = bs.wrapping_sub(mean);
            self.model.bin_summ[row][col] = new_bs;
            self.model.init_esc = EXP_ESCAPE[(new_bs >> 10) as usize] as i32;
            self.model.num_masked = 1;
            self.model.char_mask[rs.symbol as usize] = self.model.esc_count;
            self.model.prev_success = 0;
            self.model.found_state = 0;
        }
    }

    fn encode_symbol1(&mut self, sym: u8) {
        let ctx = self.model.min_context;
        let num_stats = self.model.sub_alloc.ctx_num_stats(ctx) as usize;
        let summ_freq = self.model.sub_alloc.ctx_summ_freq(ctx);
        let stats = self.model.sub_alloc.ctx_stats(ctx);
        let scale = summ_freq as u32;
        let mut s0 = self.model.sub_alloc.read_state(stats);
        if s0.symbol == sym {
            let hi_cnt = s0.freq as u32;
            self.model.prev_success = u8::from(2 * hi_cnt > scale);
            self.model.run_length += self.model.prev_success as i32;
            self.encode_range(0, hi_cnt, scale);
            self.model.found_state = stats;
            s0.freq = s0.freq.wrapping_add(4);
            self.model.sub_alloc.write_state(stats, s0);
            self.model
                .sub_alloc
                .set_ctx_summ_freq(ctx, summ_freq.wrapping_add(4));
            if s0.freq > MAX_FREQ {
                self.rescale_count += 1;
                self.model.rescale();
            }
            return;
        }
        self.model.prev_success = 0;
        let mut lo_cnt = s0.freq as u32;
        let mut p = stats;
        for _ in 1..num_stats {
            p += STATE_SIZE;
            let s = self.model.sub_alloc.read_state(p);
            if s.symbol == sym {
                self.encode_range(lo_cnt, lo_cnt + s.freq as u32, scale);
                let prev_f = s.freq;
                self.model.update1(p);
                if prev_f.wrapping_add(4) > MAX_FREQ {
                    self.rescale_count += 1;
                }
                return;
            }
            lo_cnt += s.freq as u32;
        }
        // Escape
        let prev_sym = self
            .model
            .sub_alloc
            .read_state(self.model.found_state)
            .symbol as usize;
        self.model.hi_bits_flag = self.model.hb2flag[prev_sym];
        self.encode_range(lo_cnt, scale, scale);
        self.model.num_masked = num_stats as i32;
        self.model.found_state = 0;
        for k in 0..num_stats {
            let s_sym = self
                .model
                .sub_alloc
                .read_state(stats + (k as u32) * STATE_SIZE)
                .symbol as usize;
            self.model.char_mask[s_sym] = self.model.esc_count;
        }
    }

    fn encode_symbol2(&mut self, sym: u8) {
        let ctx = self.model.min_context;
        let num_stats = self.model.sub_alloc.ctx_num_stats(ctx) as i32;
        let diff = num_stats - self.model.num_masked;
        let (esc_scale, see2_idx) = self.model.make_esc_freq2(diff);
        let stats = self.model.sub_alloc.ctx_stats(ctx);
        let mut ps = [0u32; 256];
        let mut ps_len = 0usize;
        let mut p = stats;
        let mut hi_cnt = 0u32;
        let mut found = None;
        for _ in 0..diff {
            while self.model.char_mask[self.model.sub_alloc.read_state(p).symbol as usize]
                == self.model.esc_count
            {
                p += STATE_SIZE;
            }
            let s = self.model.sub_alloc.read_state(p);
            if s.symbol == sym {
                found = Some((p, hi_cnt, s.freq as u32));
            }
            hi_cnt += s.freq as u32;
            ps[ps_len] = p;
            ps_len += 1;
            p += STATE_SIZE;
        }
        let scale = esc_scale + hi_cnt;
        if let Some((chosen, lo_cnt, freq)) = found {
            self.encode_range(lo_cnt, lo_cnt + freq, scale);
            if let Some((r, c)) = see2_idx {
                self.model.see2_cont[r][c].update();
            } else {
                self.model.dummy_see2_cont.update();
            }
            if self.model.sub_alloc.read_state(chosen).freq.wrapping_add(4) > MAX_FREQ {
                self.rescale_count += 1;
            }
            self.model.update2(chosen);
        } else {
            self.encode_range(hi_cnt, scale, scale);
            for &cand in &ps[..ps_len] {
                let s_sym = self.model.sub_alloc.read_state(cand).symbol as usize;
                self.model.char_mask[s_sym] = self.model.esc_count;
            }
            if let Some((r, c)) = see2_idx {
                self.model.see2_cont[r][c].record_escape(scale);
            } else {
                self.model.dummy_see2_cont.record_escape(scale);
            }
            self.model.num_masked = num_stats;
        }
    }

    pub(crate) fn flush_range_coder(&mut self) {
        for _ in 0..4 {
            self.out.push((self.low >> 24) as u8);
            self.low <<= 8;
        }
    }

    pub(crate) fn take_bytes(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.out)
    }
}
