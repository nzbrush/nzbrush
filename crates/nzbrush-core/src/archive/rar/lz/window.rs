//! Bounded circular LZ77 sliding window shared by RAR 2.0 and RAR 2.9 decoders.

use super::super::bitstream::{BitSource, ChunkedBitReader};
use super::super::vm::RarVmEngine;
use super::huffman::CanonHuff;
use crate::error::{NzbError, Result};
use std::io::Write;

pub(super) const WINDOW_FLUSH_THRESHOLD: usize = 64 * 1024;

/// Bounded circular LZ77 sliding window that flushes decoded output directly to a `Write` sink
/// while retaining the trailing dictionary for backreferences and solid archives.
pub(super) struct SlidingWindow {
    pub(super) size: usize,
    mask: usize,
    buf: Vec<u8>,
    write_pos: usize,
    pending: usize,
    total_written: u64,
}

impl SlidingWindow {
    pub(super) fn new(size: usize) -> Self {
        debug_assert!(size.is_power_of_two() && size >= WINDOW_FLUSH_THRESHOLD * 2);
        Self {
            size,
            mask: size - 1,
            buf: Vec::new(),
            write_pos: 0,
            pending: 0,
            total_written: 0,
        }
    }

    pub(super) fn ensure_allocated(&mut self) {
        if self.buf.is_empty() {
            self.buf.resize(self.size, 0);
        }
    }

    pub(super) fn reset(&mut self) {
        self.write_pos = 0;
        self.pending = 0;
        self.total_written = 0;
    }

    #[inline]
    pub(super) fn pending_bytes(&self) -> usize {
        self.pending
    }

    #[inline]
    pub(super) fn flush_threshold(&self, has_pending_filters: bool) -> usize {
        if has_pending_filters {
            self.size - 512
        } else {
            WINDOW_FLUSH_THRESHOLD
        }
    }

    #[inline]
    pub(super) fn needs_flush(&self, has_pending_filters: bool) -> bool {
        self.pending >= self.flush_threshold(has_pending_filters)
    }

    #[inline]
    pub(super) fn flush_to<W: Write>(&mut self, out: &mut W) -> Result<u64> {
        let flushed = self.pending as u64;
        if self.pending == 0 {
            return Ok(0);
        }
        let start = (self.write_pos + self.size - self.pending) & self.mask;
        if start + self.pending <= self.size {
            out.write_all(&self.buf[start..start + self.pending])?;
        } else {
            let first = self.size - start;
            out.write_all(&self.buf[start..self.size])?;
            out.write_all(&self.buf[..self.pending - first])?;
        }
        self.pending = 0;
        Ok(flushed)
    }

    #[inline]
    pub(super) fn flush_with_vm<W: Write>(
        &mut self,
        vm: &mut RarVmEngine,
        written_file_size: &mut u64,
        out: &mut W,
        final_flush: bool,
    ) -> Result<()> {
        if !vm.has_pending_filters() {
            *written_file_size += self.flush_to(out)?;
            return Ok(());
        }
        self.pending = vm.flush_window_with_filters(
            &self.buf,
            self.size,
            self.mask,
            self.write_pos,
            self.pending,
            written_file_size,
            out,
            final_flush,
        )?;
        Ok(())
    }

    #[inline]
    pub(super) fn bytes_until_first_pending_filter_end(&self, vm: &RarVmEngine) -> Option<usize> {
        let wr_ptr = (self.write_pos + self.size - self.pending) & self.mask;
        vm.bytes_until_first_pending_filter_end(wr_ptr, self.pending, self.mask)
    }

    #[inline]
    pub(super) fn add_vm_code(
        &self,
        vm: &mut RarVmEngine,
        first_byte: u8,
        vm_code: &[u8],
    ) -> Result<()> {
        vm.add_vm_code(
            first_byte,
            vm_code,
            self.write_pos,
            self.pending,
            self.size,
            self.mask,
        )
    }

    #[inline(always)]
    pub(super) fn push_byte<W: Write>(&mut self, b: u8, out: &mut W) -> Result<()> {
        self.buf[self.write_pos] = b;
        self.write_pos = (self.write_pos + 1) & self.mask;
        self.pending += 1;
        self.total_written += 1;
        if self.pending >= WINDOW_FLUSH_THRESHOLD {
            self.flush_to(out)?;
        }
        Ok(())
    }

    #[inline(always)]
    pub(super) fn push_byte_raw(&mut self, b: u8) {
        let wp = self.write_pos;
        self.buf[wp] = b;
        self.write_pos = (wp + 1) & self.mask;
        self.pending += 1;
        self.total_written += 1;
    }

    #[inline]
    pub(super) fn decode_literal_run<B: BitSource>(
        &mut self,
        first_byte: u8,
        max_bytes: u64,
        flush_thresh: usize,
        main_tbl: &CanonHuff,
        br: &mut B,
    ) -> Result<(usize, Option<usize>)> {
        let max_run = max_bytes
            .min((flush_thresh - self.pending) as u64)
            .min((self.size - self.write_pos) as u64) as usize;
        let mut wp = self.write_pos;
        let end_wp = wp + max_run;
        self.buf[wp] = first_byte;
        wp += 1;
        let rem_slice = &mut self.buf[wp..end_wp];
        // SAFETY: `MaybeUninit<u8>` is layout-compatible with `u8` and `decode_fast_literals`
        // only writes initialized bytes into `rem_slice`.
        let uninit = unsafe {
            std::slice::from_raw_parts_mut(
                rem_slice.as_mut_ptr().cast::<std::mem::MaybeUninit<u8>>(),
                rem_slice.len(),
            )
        };
        let (fast_n, mut next_sym) = main_tbl.decode_fast_literals(br, uninit, usize::MAX)?;
        wp += fast_n;
        if next_sym.is_none() {
            while wp < end_wp {
                let s = main_tbl.decode(br)? as usize;
                if s < 256 {
                    self.buf[wp] = s as u8;
                    wp += 1;
                } else {
                    next_sym = Some(s);
                    break;
                }
            }
        }
        let written = wp - self.write_pos;
        self.write_pos = wp & self.mask;
        self.pending += written;
        self.total_written += written as u64;
        Ok((written, next_sym))
    }

    /// Write `first_byte` and greedily decode consecutive `<= 10`-bit literals (`sym < 256`)
    /// from `ChunkedBitReader` while at least 64 bits remain buffered, stopping cleanly *before*
    /// consuming any non-literal (`sym >= 256`), `> 10`-bit code, or near-boundary tail bits.
    #[inline]
    pub(super) fn push_literal_and_fast_run(
        &mut self,
        first_byte: u8,
        max_bytes: u64,
        flush_thresh: usize,
        main_tbl: &CanonHuff,
        br: &mut ChunkedBitReader,
    ) -> usize {
        let max_run = max_bytes
            .min((flush_thresh - self.pending) as u64)
            .min((self.size - self.write_pos) as u64) as usize;
        debug_assert!(max_run >= 1);
        let mut wp = self.write_pos;
        let end_wp = wp + max_run;
        self.buf[wp] = first_byte;
        wp += 1;

        while wp < end_wp && br.remaining_bits() >= 64 {
            let _ = br.refill();
            let mut buf = br.bit_buf();
            let start_cnt = br.bit_cnt();
            let mut cnt = start_cnt;
            let mut hit_non_fast_lit = false;
            while cnt >= 10 && wp < end_wp {
                let e = main_tbl.fast_peek(buf);
                if e.wrapping_sub(1) >= 0x0FFF {
                    hit_non_fast_lit = true;
                    break;
                }
                let b = (e & 0x0F) as u32;
                buf <<= b;
                cnt -= b;
                self.buf[wp] = (e >> 4) as u8;
                wp += 1;
            }
            let consumed = (start_cnt - cnt) as usize;
            if consumed != 0 {
                br.commit_bits(buf, consumed);
            }
            if hit_non_fast_lit {
                break;
            }
        }

        let written = wp - self.write_pos;
        self.write_pos = wp & self.mask;
        self.pending += written;
        self.total_written += written as u64;
        written
    }

    #[inline]
    pub(super) fn copy_match<W: Write>(
        &mut self,
        dist: usize,
        length: usize,
        remaining: u64,
        out: &mut W,
    ) -> Result<u64> {
        self.validate_dist(dist)?;
        let count = (length as u64).min(remaining) as usize;
        let mut left = count;
        while left != 0 {
            let n = left
                .min(self.size - self.write_pos)
                .min(WINDOW_FLUSH_THRESHOLD - self.pending);
            self.copy_match_chunk_raw(dist, n);
            left -= n;
            if self.pending == WINDOW_FLUSH_THRESHOLD {
                self.flush_to(out)?;
            }
        }
        Ok(count as u64)
    }

    #[inline]
    pub(super) fn copy_match_with_vm<W: Write>(
        &mut self,
        dist: usize,
        length: usize,
        vm: &mut RarVmEngine,
        written_file_size: &mut u64,
        out: &mut W,
    ) -> Result<u64> {
        self.validate_dist(dist)?;
        let mut left = length;
        while left != 0 {
            if self.needs_flush(vm.has_pending_filters()) {
                self.flush_with_vm(vm, written_file_size, out, false)?;
            }
            let thresh = self.flush_threshold(vm.has_pending_filters());
            let avail = thresh - self.pending;
            let n = left.min(self.size - self.write_pos).min(avail);
            self.copy_match_chunk_raw(dist, n);
            left -= n;
            if self.needs_flush(vm.has_pending_filters()) {
                self.flush_with_vm(vm, written_file_size, out, false)?;
            }
        }
        Ok(length as u64)
    }

    #[inline]
    fn validate_dist(&self, dist: usize) -> Result<()> {
        if dist == 0 || dist > self.size || (dist as u64) > self.total_written {
            return Err(NzbError::Archive(format!(
                "Invalid RAR4 LZ distance {dist} at window pos {}",
                self.total_written
            )));
        }
        Ok(())
    }

    /// Copy a single chunk of up to `n` bytes from `dist` bytes back inside the circular window
    /// without flushing. Caller must ensure `dist` is valid and `n <= self.size - self.write_pos`.
    #[inline]
    fn copy_match_chunk_raw(&mut self, dist: usize, n: usize) {
        let start = self.write_pos;
        let src = (start + self.size - dist) & self.mask;
        if dist == 1 {
            let value = self.buf[src];
            self.buf[start..start + n].fill(value);
        } else if dist >= n && src + n <= self.size {
            if n <= 16 {
                for i in 0..n {
                    self.buf[start + i] = self.buf[src + i];
                }
            } else {
                self.buf.copy_within(src..src + n, start);
            }
        } else {
            let mut written = n.min(dist);
            let first = written.min(self.size - src);
            self.buf.copy_within(src..src + first, start);
            if written > first {
                self.buf.copy_within(..written - first, start + first);
            }
            while written < n {
                let more = written.min(n - written);
                self.buf.copy_within(start..start + more, start + written);
                written += more;
            }
        }
        self.write_pos = (start + n) & self.mask;
        self.pending += n;
        self.total_written += n as u64;
    }
}

#[cfg(test)]
mod window_tests {
    use super::*;

    #[test]
    fn matches_scalar_across_window_wrap_and_flush() {
        let mut window = SlidingWindow::new(2 * WINDOW_FLUSH_THRESHOLD);
        window.ensure_allocated();
        let mut sink = Vec::new();
        let mut want = Vec::new();
        for i in 0..window.size + 41 {
            let b = (i ^ (i >> 9)) as u8;
            window.push_byte(b, &mut sink).unwrap();
            want.push(b);
        }
        for distance in [1, 2, 19, 317, window.size - 2, window.size] {
            let count = 2 * window.size + 7;
            for _ in 0..count {
                want.push(want[want.len() - distance]);
            }
            assert_eq!(
                window
                    .copy_match(distance, count, u64::MAX, &mut sink)
                    .unwrap(),
                count as u64
            );
        }
        window.flush_to(&mut sink).unwrap();
        assert_eq!(sink, want);
    }
}
