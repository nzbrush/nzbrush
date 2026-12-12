//! MSB-first 64-bit register bitstream readers shared by RAR LZ77/Huffman and PPMd decoders.

use crate::error::{NzbError, Result};
use std::io::Read;

const STREAM_BUF_SIZE: usize = 64 * 1024;

/// Common MSB-first bit source abstraction for slice and streaming readers.
pub(crate) trait BitSource {
    fn read_bits(&mut self, n: usize) -> Result<u32>;
    /// Read 8 bits, returning `(0, true)` on clean EOF instead of error (required by PPMd range coder).
    fn read_byte_or_zero(&mut self) -> Result<(u8, bool)>;
    fn align_byte(&mut self) -> Result<()>;
    /// Current 64-bit register holding `bit_cnt()` unread bits left-aligned at the MSB
    /// (lower bits zeroed on EOF).
    fn bit_buf(&self) -> u64;
    /// Number of valid unread bits currently buffered in `bit_buf()`.
    fn bit_cnt(&self) -> u32;
    /// Refill `bit_buf()` up to 57..=64 bits (or all remaining bits at EOF).
    fn refill(&mut self) -> Result<()>;
    /// Consume `n` (`1..=15`) bits already known to be present in `bit_buf()`.
    fn consume_unchecked(&mut self, n: usize);
    /// Commit a locally shifted `bit_buf` after consuming `consumed` bits.
    fn commit_bits(&mut self, bit_buf: u64, consumed: usize);
    /// Returns true if at least `need_bits` remain before `bit_limit` (always true for streaming).
    fn bit_pos_limit_ok(&self, need_bits: usize, bit_limit: usize) -> bool;
    /// Returns true when the source is push-fed and additional input chunks may still arrive.
    #[inline(always)]
    fn is_streaming_incomplete(&self) -> bool {
        false
    }
    /// Record and return an underflow error when more bits were needed than currently buffered.
    #[inline(always)]
    fn underflow_error(&mut self) -> NzbError {
        NzbError::Archive("Unexpected EOF in RAR bitstream".into())
    }
}

/// 64-bit register bitstream reader over a borrowed slice (MSB-first, matching RAR 2.0 / 2.9 / 5.0 wire order).
pub(crate) struct MsbBitReader<'a> {
    data: &'a [u8],
    pub bit_pos: usize,
    total_bits: usize,
    bit_buf: u64,
    bit_cnt: u32,
}

impl<'a> MsbBitReader<'a> {
    #[inline]
    pub fn new(data: &'a [u8]) -> Self {
        let mut reader = Self {
            data,
            bit_pos: 0,
            total_bits: data.len() * 8,
            bit_buf: 0,
            bit_cnt: 0,
        };
        reader.refill_slice();
        reader
    }

    #[inline(always)]
    fn refill_slice(&mut self) {
        let bpos = self.bit_pos >> 3;
        let sub = (self.bit_pos & 7) as u32;
        if bpos + 8 <= self.data.len() {
            let raw = u64::from_be_bytes(self.data[bpos..bpos + 8].try_into().unwrap());
            self.bit_buf = raw << sub;
            self.bit_cnt = 64 - sub;
        } else {
            self.refill_tail(bpos, sub);
        }
    }

    #[cold]
    #[inline(never)]
    fn refill_tail(&mut self, bpos: usize, sub: u32) {
        let rem = self.data.len().saturating_sub(bpos);
        let mut tmp = [0u8; 8];
        if rem > 0 {
            tmp[..rem].copy_from_slice(&self.data[bpos..bpos + rem]);
        }
        self.bit_buf = u64::from_be_bytes(tmp) << sub;
        self.bit_cnt = self.total_bits.saturating_sub(self.bit_pos) as u32;
    }
}

impl BitSource for MsbBitReader<'_> {
    #[inline(always)]
    fn bit_buf(&self) -> u64 {
        self.bit_buf
    }

    #[inline(always)]
    fn bit_cnt(&self) -> u32 {
        self.bit_cnt
    }

    #[inline(always)]
    fn refill(&mut self) -> Result<()> {
        self.refill_slice();
        Ok(())
    }

    #[inline(always)]
    fn consume_unchecked(&mut self, n: usize) {
        self.bit_buf <<= n;
        self.bit_cnt -= n as u32;
        self.bit_pos += n;
    }

    #[inline(always)]
    fn commit_bits(&mut self, bit_buf: u64, consumed: usize) {
        self.bit_buf = bit_buf;
        self.bit_cnt -= consumed as u32;
        self.bit_pos += consumed;
    }

    #[inline(always)]
    fn bit_pos_limit_ok(&self, need_bits: usize, bit_limit: usize) -> bool {
        bit_limit.saturating_sub(self.bit_pos) >= need_bits
    }

    #[inline]
    fn align_byte(&mut self) -> Result<()> {
        let rem = self.bit_pos & 7;
        if rem != 0 {
            let skip = 8 - rem;
            self.bit_pos += skip;
            if (self.bit_cnt as usize) >= skip {
                self.bit_buf <<= skip;
                self.bit_cnt -= skip as u32;
            } else {
                self.bit_buf = 0;
                self.bit_cnt = 0;
            }
        }
        Ok(())
    }

    #[inline(always)]
    fn read_bits(&mut self, n: usize) -> Result<u32> {
        if n == 0 {
            return Ok(0);
        }
        if n > 32 {
            return Err(NzbError::Archive("RAR bit read > 32".into()));
        }
        if (self.bit_cnt as usize) < n {
            self.refill_slice();
            if (self.bit_cnt as usize) < n {
                return Err(NzbError::Archive("Unexpected EOF in RAR bitstream".into()));
            }
        }
        let val = (self.bit_buf >> (64 - n)) as u32;
        self.bit_buf <<= n;
        self.bit_cnt -= n as u32;
        self.bit_pos += n;
        Ok(val)
    }

    #[inline(always)]
    fn read_byte_or_zero(&mut self) -> Result<(u8, bool)> {
        if self.bit_cnt < 8 {
            self.refill_slice();
            if self.bit_cnt < 8 {
                let rem = self.bit_cnt as usize;
                if rem > 0 {
                    self.bit_buf = 0;
                    self.bit_cnt = 0;
                    self.bit_pos += rem;
                }
                return Ok((0, true));
            }
        }
        let val = (self.bit_buf >> 56) as u8;
        self.bit_buf <<= 8;
        self.bit_cnt -= 8;
        self.bit_pos += 8;
        Ok((val, false))
    }
}

/// Buffered streaming MSB-first 64-bit register bitstream reader over any `std::io::Read` (64 KiB buffer).
/// Maintains `bit_cnt` unread bits left-aligned at the MSB of `bit_buf` with all lower bits zeroed.
pub(crate) struct StreamingBitReader<R: Read> {
    reader: R,
    buf: Vec<u8>,
    pos: usize,
    len: usize,
    bit_buf: u64,
    bit_cnt: u32,
    eof: bool,
}

impl<R: Read> StreamingBitReader<R> {
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            buf: vec![0u8; STREAM_BUF_SIZE],
            pos: 0,
            len: 0,
            bit_buf: 0,
            bit_cnt: 0,
            eof: false,
        }
    }

    #[inline(always)]
    fn refill_inner(&mut self) -> Result<()> {
        if self.bit_cnt <= 56 && self.len - self.pos >= 8 {
            let add_bytes = ((64 - self.bit_cnt) >> 3) as usize;
            let raw = u64::from_be_bytes(self.buf[self.pos..self.pos + 8].try_into().unwrap());
            let add_bits = (add_bytes as u32) << 3;
            let masked = raw & (!0u64 << (64 - add_bits));
            self.bit_buf |= masked >> self.bit_cnt;
            self.pos += add_bytes;
            self.bit_cnt += add_bits;
            return Ok(());
        }
        self.refill_slow()
    }

    #[cold]
    #[inline(never)]
    fn refill_slow(&mut self) -> Result<()> {
        while self.bit_cnt <= 56 {
            if self.pos >= self.len {
                if self.eof {
                    break;
                }
                let n = self.reader.read(&mut self.buf)?;
                if n == 0 {
                    self.eof = true;
                    break;
                }
                self.pos = 0;
                self.len = n;
                if self.len >= 8 {
                    return self.refill_inner();
                }
            }
            let b = self.buf[self.pos] as u64;
            self.pos += 1;
            self.bit_buf |= b << (56 - self.bit_cnt);
            self.bit_cnt += 8;
        }
        Ok(())
    }
}

impl<R: Read> BitSource for StreamingBitReader<R> {
    #[inline(always)]
    fn bit_buf(&self) -> u64 {
        self.bit_buf
    }

    #[inline(always)]
    fn bit_cnt(&self) -> u32 {
        self.bit_cnt
    }

    #[inline(always)]
    fn refill(&mut self) -> Result<()> {
        self.refill_inner()
    }

    #[inline(always)]
    fn consume_unchecked(&mut self, n: usize) {
        self.bit_buf <<= n;
        self.bit_cnt -= n as u32;
    }

    #[inline(always)]
    fn commit_bits(&mut self, bit_buf: u64, consumed: usize) {
        self.bit_buf = bit_buf;
        self.bit_cnt -= consumed as u32;
    }

    #[inline(always)]
    fn bit_pos_limit_ok(&self, _need_bits: usize, _bit_limit: usize) -> bool {
        true
    }

    #[inline]
    fn align_byte(&mut self) -> Result<()> {
        let rem = (self.bit_cnt & 7) as usize;
        if rem != 0 {
            self.bit_buf <<= rem;
            self.bit_cnt -= rem as u32;
        }
        Ok(())
    }

    #[inline(always)]
    fn read_bits(&mut self, n: usize) -> Result<u32> {
        if n == 0 {
            return Ok(0);
        }
        if n > 32 {
            return Err(NzbError::Archive("RAR bit read > 32".into()));
        }
        if (self.bit_cnt as usize) < n {
            self.refill_inner()?;
            if (self.bit_cnt as usize) < n {
                return Err(NzbError::Archive("Unexpected EOF in RAR bitstream".into()));
            }
        }
        let val = (self.bit_buf >> (64 - n)) as u32;
        self.bit_buf <<= n;
        self.bit_cnt -= n as u32;
        Ok(val)
    }

    #[inline(always)]
    fn read_byte_or_zero(&mut self) -> Result<(u8, bool)> {
        if self.bit_cnt < 8 {
            self.refill_inner()?;
            if self.bit_cnt < 8 {
                self.bit_buf = 0;
                self.bit_cnt = 0;
                return Ok((0, true));
            }
        }
        let val = (self.bit_buf >> 56) as u8;
        self.bit_buf <<= 8;
        self.bit_cnt -= 8;
        Ok((val, false))
    }
}

/// Suspendable push-fed MSB-first 64-bit register bitstream reader for cross-volume RAR4 streaming.
///
/// Supports O(1) `checkpoint()` / `restore()` across arbitrary volume split boundaries: when
/// `eof == false` and a bit read or Huffman lookup needs bits that have not arrived yet,
/// `needs_more_input()` is latched so the caller can restore the cursor to the pre-step
/// checkpoint before mutating decoder state.
pub(crate) struct ChunkedBitReader {
    buf: Vec<u8>,
    bit_pos: usize,
    total_bits: usize,
    bit_buf: u64,
    bit_cnt: u32,
    eof: bool,
    need_more: bool,
}

impl ChunkedBitReader {
    pub fn new() -> Self {
        Self {
            buf: Vec::new(),
            bit_pos: 0,
            total_bits: 0,
            bit_buf: 0,
            bit_cnt: 0,
            eof: false,
            need_more: false,
        }
    }

    pub fn feed(&mut self, chunk: &[u8]) {
        if chunk.is_empty() {
            return;
        }
        let drop_bytes = self.bit_pos >> 3;
        if drop_bytes >= STREAM_BUF_SIZE {
            self.buf.drain(..drop_bytes);
            self.bit_pos &= 7;
        }
        self.buf.extend_from_slice(chunk);
        self.total_bits = self.buf.len() * 8;
        self.need_more = false;
        self.refill_slice();
    }

    #[inline]
    pub fn set_eof(&mut self) {
        self.eof = true;
        self.need_more = false;
        self.refill_slice();
    }

    #[inline(always)]
    pub fn is_eof(&self) -> bool {
        self.eof
    }

    #[inline(always)]
    pub fn needs_more_input(&self) -> bool {
        self.need_more
    }

    #[inline(always)]
    pub fn checkpoint(&self) -> usize {
        self.bit_pos
    }

    #[inline(always)]
    pub fn restore(&mut self, mark: usize) {
        debug_assert!(mark <= self.total_bits);
        self.bit_pos = mark;
        self.need_more = false;
        self.refill_slice();
    }

    #[inline(always)]
    pub fn remaining_bits(&self) -> usize {
        self.total_bits.saturating_sub(self.bit_pos)
    }

    #[inline(always)]
    fn refill_slice(&mut self) {
        let bpos = self.bit_pos >> 3;
        let sub = (self.bit_pos & 7) as u32;
        if bpos + 8 <= self.buf.len() {
            let raw = u64::from_be_bytes(self.buf[bpos..bpos + 8].try_into().unwrap());
            self.bit_buf = raw << sub;
            self.bit_cnt = 64 - sub;
        } else {
            self.refill_tail(bpos, sub);
        }
    }

    #[cold]
    #[inline(never)]
    fn refill_tail(&mut self, bpos: usize, sub: u32) {
        let rem = self.buf.len().saturating_sub(bpos);
        let mut tmp = [0u8; 8];
        if rem > 0 {
            tmp[..rem].copy_from_slice(&self.buf[bpos..bpos + rem]);
        }
        self.bit_buf = u64::from_be_bytes(tmp) << sub;
        self.bit_cnt = self.total_bits.saturating_sub(self.bit_pos) as u32;
    }
}

impl BitSource for ChunkedBitReader {
    #[inline(always)]
    fn bit_buf(&self) -> u64 {
        self.bit_buf
    }

    #[inline(always)]
    fn bit_cnt(&self) -> u32 {
        self.bit_cnt
    }

    #[inline(always)]
    fn refill(&mut self) -> Result<()> {
        self.refill_slice();
        Ok(())
    }

    #[inline(always)]
    fn consume_unchecked(&mut self, n: usize) {
        self.bit_buf <<= n;
        self.bit_cnt -= n as u32;
        self.bit_pos += n;
    }

    #[inline(always)]
    fn commit_bits(&mut self, bit_buf: u64, consumed: usize) {
        self.bit_buf = bit_buf;
        self.bit_cnt -= consumed as u32;
        self.bit_pos += consumed;
    }

    #[inline(always)]
    fn bit_pos_limit_ok(&self, need_bits: usize, bit_limit: usize) -> bool {
        bit_limit.saturating_sub(self.bit_pos) >= need_bits
    }

    #[inline(always)]
    fn is_streaming_incomplete(&self) -> bool {
        !self.eof
    }

    #[inline(always)]
    fn underflow_error(&mut self) -> NzbError {
        if !self.eof {
            self.need_more = true;
        }
        NzbError::Archive("Unexpected EOF in RAR bitstream".into())
    }

    #[inline]
    fn align_byte(&mut self) -> Result<()> {
        let rem = self.bit_pos & 7;
        if rem != 0 {
            let skip = 8 - rem;
            self.bit_pos += skip;
            if (self.bit_cnt as usize) >= skip {
                self.bit_buf <<= skip;
                self.bit_cnt -= skip as u32;
            } else {
                self.bit_buf = 0;
                self.bit_cnt = 0;
            }
        }
        Ok(())
    }

    #[inline(always)]
    fn read_bits(&mut self, n: usize) -> Result<u32> {
        if n == 0 {
            return Ok(0);
        }
        if n > 32 {
            return Err(NzbError::Archive("RAR bit read > 32".into()));
        }
        if (self.bit_cnt as usize) < n {
            self.refill_slice();
            if (self.bit_cnt as usize) < n {
                return Err(self.underflow_error());
            }
        }
        let val = (self.bit_buf >> (64 - n)) as u32;
        self.bit_buf <<= n;
        self.bit_cnt -= n as u32;
        self.bit_pos += n;
        Ok(val)
    }

    #[inline(always)]
    fn read_byte_or_zero(&mut self) -> Result<(u8, bool)> {
        if self.bit_cnt < 8 {
            self.refill_slice();
            if self.bit_cnt < 8 {
                if !self.eof {
                    self.need_more = true;
                    return Err(NzbError::Archive("Unexpected EOF in RAR bitstream".into()));
                }
                let rem = self.bit_cnt as usize;
                if rem > 0 {
                    self.bit_buf = 0;
                    self.bit_cnt = 0;
                    self.bit_pos += rem;
                }
                return Ok((0, true));
            }
        }
        let val = (self.bit_buf >> 56) as u8;
        self.bit_buf <<= 8;
        self.bit_cnt -= 8;
        self.bit_pos += 8;
        Ok((val, false))
    }
}
