//! Pure-Rust RAR 2.9 / RAR 3.x / RAR 4.x (`UnpVer == 29`) and RAR 2.0 / RAR 2.6 (`UnpVer == 20/26`)
//! streaming LZ77 + Canonical Huffman decompressors, RAR4 `LHD_UNICODE` filename decoder, and RAR 2.9 encoder.

use crate::error::{NzbError, Result};
use std::io::{Cursor, Read, Write};

const STREAM_BUF_SIZE: usize = 64 * 1024;
const WINDOW_FLUSH_THRESHOLD: usize = 64 * 1024;
const RAR20_WINDOW_SIZE: usize = 1 << 20; // 1 MiB max RAR 2.0 dictionary
const RAR29_WINDOW_SIZE: usize = 1 << 22; // 4 MiB max RAR 2.9 / 3.x / 4.x dictionary

/// Common MSB-first bit source abstraction for slice and streaming readers.
pub(crate) trait BitSource {
    fn read_bits(&mut self, n: usize) -> Result<u32>;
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
}

const FAST_HUFF_BITS: usize = 10;
const FAST_HUFF_SIZE: usize = 1 << FAST_HUFF_BITS;
const MAX_HUFF_SYMBOLS: usize = 320;

/// Fast flat canonical Huffman table supporting up to 15-bit codes with a 10-bit (2 KiB L1-resident)
/// single-lookup prefix table and zero-loop 15-bit peek resolution for 11..=15-bit codes.
#[derive(Clone)]
pub(crate) struct CanonHuff {
    max_len: usize,
    count: [u32; 16],
    first_code: [u32; 16],
    first_sym: [usize; 16],
    symbols: [u16; MAX_HUFF_SYMBOLS],
    /// Packed `((symbol as u16) << 4) | (bit_len as u16)`; `0` means `bit_len > 10` or unmapped.
    /// Fast literals (`sym < 256, bits in 1..=10`) satisfy `entry.wrapping_sub(1) < 0x0FFF`.
    fast: [u16; FAST_HUFF_SIZE],
}

impl Default for CanonHuff {
    fn default() -> Self {
        Self {
            max_len: 0,
            count: [0; 16],
            first_code: [0; 16],
            first_sym: [0; 16],
            symbols: [0; MAX_HUFF_SYMBOLS],
            fast: [0; FAST_HUFF_SIZE],
        }
    }
}

impl CanonHuff {
    pub fn from_lengths(lengths: &[u8]) -> Result<Self> {
        if lengths.len() > MAX_HUFF_SYMBOLS {
            return Err(NzbError::Archive("RAR Huffman symbol count > 320".into()));
        }
        let max_len = lengths.iter().copied().max().unwrap_or(0) as usize;
        if max_len > 15 {
            return Err(NzbError::Archive("RAR Huffman code length > 15".into()));
        }
        let mut count = [0u32; 16];
        for &l in lengths {
            if l > 0 {
                count[l as usize] += 1;
            }
        }
        let mut first_code = [0u32; 16];
        let mut first_sym = [0usize; 16];
        let mut code = 0u32;
        let mut total = 0usize;
        for bits in 1..=max_len {
            code = (code + count[bits - 1]) << 1;
            first_code[bits] = code;
            first_sym[bits] = total;
            total += count[bits] as usize;
        }
        let mut symbols = [0u16; MAX_HUFF_SYMBOLS];
        let mut offsets = first_sym;
        for (sym, &l) in lengths.iter().enumerate() {
            if l > 0 {
                let idx = offsets[l as usize];
                offsets[l as usize] += 1;
                symbols[idx] = sym as u16;
            }
        }
        let mut fast = [0u16; FAST_HUFF_SIZE];
        for bits in 1..=max_len.min(FAST_HUFF_BITS) {
            let shift = FAST_HUFF_BITS - bits;
            let span = 1usize << shift;
            let base_code = first_code[bits] as usize;
            let base_sym = first_sym[bits];
            for j in 0..count[bits] as usize {
                let start = ((base_code + j) << shift).min(FAST_HUFF_SIZE);
                let end = (start + span).min(FAST_HUFF_SIZE);
                let packed = (symbols[base_sym + j] << 4) | (bits as u16);
                fast[start..end].fill(packed);
            }
        }
        Ok(Self {
            max_len,
            count,
            first_code,
            first_sym,
            symbols,
            fast,
        })
    }

    #[inline(always)]
    pub fn decode<B: BitSource>(&self, br: &mut B) -> Result<u16> {
        if br.bit_cnt() < 15 {
            br.refill()?;
            if br.bit_cnt() < 15 {
                return self.decode_eof(br);
            }
        }
        let buf = br.bit_buf();
        let entry = self.fast[(buf >> (64 - FAST_HUFF_BITS)) as usize];
        let bits = (entry & 0x0F) as usize;
        if bits != 0 {
            br.consume_unchecked(bits);
            return Ok(entry >> 4);
        }
        self.decode_long(br, (buf >> 49) as u32, false)
    }

    /// Decode consecutive fast-table literals (`sym < 256`, code length `<= FAST_HUFF_BITS`)
    /// directly in registers, draining the entire 64-bit bit buffer before each refill.
    #[inline]
    pub fn decode_fast_literals<B: BitSource>(
        &self,
        br: &mut B,
        out: &mut [std::mem::MaybeUninit<u8>],
        bit_limit: usize,
    ) -> Result<(usize, Option<usize>)> {
        let mut n = 0usize;
        let limit = out.len();
        let fast = &self.fast;
        let out_ptr = out.as_mut_ptr();
        while n < limit && br.bit_pos_limit_ok(64, bit_limit) {
            if br.bit_cnt() < FAST_HUFF_BITS as u32 {
                br.refill()?;
                if br.bit_cnt() < FAST_HUFF_BITS as u32 {
                    break;
                }
            }
            let mut buf = br.bit_buf();
            let start_cnt = br.bit_cnt();
            let mut cnt = start_cnt;
            while cnt >= FAST_HUFF_BITS as u32 && n < limit {
                let e = fast[(buf >> (64 - FAST_HUFF_BITS)) as usize];
                if e.wrapping_sub(1) >= 0x0FFF {
                    if e != 0 {
                        let b = (e & 0x0F) as u32;
                        let consumed = (start_cnt - cnt + b) as usize;
                        br.commit_bits(buf << b, consumed);
                        return Ok((n, Some((e >> 4) as usize)));
                    }
                    let consumed = (start_cnt - cnt) as usize;
                    if consumed != 0 {
                        br.commit_bits(buf, consumed);
                    }
                    return Ok((n, None));
                }
                let b = (e & 0x0F) as u32;
                buf <<= b;
                cnt -= b;
                // SAFETY: `n < limit == out.len()`.
                unsafe {
                    (*out_ptr.add(n)).write((e >> 4) as u8);
                }
                n += 1;
            }
            let consumed = (start_cnt - cnt) as usize;
            if consumed != 0 {
                br.commit_bits(buf, consumed);
            }
        }
        Ok((n, None))
    }

    #[cold]
    #[inline(never)]
    fn decode_long<B: BitSource>(&self, br: &mut B, v15: u32, check_eof: bool) -> Result<u16> {
        for len in (FAST_HUFF_BITS + 1)..=self.max_len {
            let cnt = self.count[len];
            if cnt > 0 {
                let c = v15 >> (15 - len);
                let fc = self.first_code[len];
                if c >= fc && c - fc < cnt {
                    if check_eof && (br.bit_cnt() as usize) < len {
                        return Err(NzbError::Archive("Unexpected EOF in RAR bitstream".into()));
                    }
                    br.consume_unchecked(len);
                    return Ok(self.symbols[self.first_sym[len] + (c - fc) as usize]);
                }
            }
        }
        Err(NzbError::Archive(
            "Invalid canonical Huffman code in RAR4 stream".into(),
        ))
    }

    #[cold]
    #[inline(never)]
    fn decode_eof<B: BitSource>(&self, br: &mut B) -> Result<u16> {
        let buf = br.bit_buf();
        let entry = self.fast[(buf >> (64 - FAST_HUFF_BITS)) as usize];
        let bits = (entry & 0x0F) as usize;
        if bits != 0 {
            if (br.bit_cnt() as usize) < bits {
                return Err(NzbError::Archive("Unexpected EOF in RAR bitstream".into()));
            }
            br.consume_unchecked(bits);
            return Ok(entry >> 4);
        }
        self.decode_long(br, (buf >> 49) as u32, true)
    }
}

/// Bounded circular LZ77 sliding window that flushes decoded output directly to a `Write` sink
/// while retaining the trailing dictionary for backreferences and solid archives.
struct SlidingWindow {
    size: usize,
    mask: usize,
    buf: Vec<u8>,
    write_pos: usize,
    pending: usize,
    total_written: u64,
}

impl SlidingWindow {
    fn new(size: usize) -> Self {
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

    fn ensure_allocated(&mut self) {
        if self.buf.is_empty() {
            self.buf.resize(self.size, 0);
        }
    }

    fn reset(&mut self) {
        self.write_pos = 0;
        self.pending = 0;
        self.total_written = 0;
    }

    #[inline]
    fn flush_to<W: Write>(&mut self, out: &mut W) -> Result<()> {
        if self.pending == 0 {
            return Ok(());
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
        Ok(())
    }

    #[inline(always)]
    fn push_byte<W: Write>(&mut self, b: u8, out: &mut W) -> Result<()> {
        self.buf[self.write_pos] = b;
        self.write_pos = (self.write_pos + 1) & self.mask;
        self.pending += 1;
        self.total_written += 1;
        if self.pending >= WINDOW_FLUSH_THRESHOLD {
            self.flush_to(out)?;
        }
        Ok(())
    }

    #[inline]
    fn copy_match<W: Write>(
        &mut self,
        dist: usize,
        length: usize,
        remaining: u64,
        out: &mut W,
    ) -> Result<u64> {
        if dist == 0 || dist > self.size || (dist as u64) > self.total_written {
            return Err(NzbError::Archive(format!(
                "Invalid RAR4 LZ distance {dist} at window pos {}",
                self.total_written
            )));
        }
        let count = (length as u64).min(remaining) as usize;
        let mut left = count;
        while left != 0 {
            let start = self.write_pos;
            let n = left
                .min(self.size - start)
                .min(WINDOW_FLUSH_THRESHOLD - self.pending);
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
            left -= n;
            if self.pending == WINDOW_FLUSH_THRESHOLD {
                self.flush_to(out)?;
            }
        }
        Ok(count as u64)
    }
}

/// Decode RAR4 `LHD_UNICODE` (flag `0x0200`) packed filename (`ascii\0encoded`).
pub fn decode_rar4_unicode_name(raw_name: &[u8], is_unicode_flag: bool) -> String {
    if !is_unicode_flag {
        return String::from_utf8_lossy(raw_name).replace('\\', "/");
    }
    let Some(nul_pos) = raw_name.iter().position(|&b| b == 0) else {
        return String::from_utf8_lossy(raw_name).replace('\\', "/");
    };
    let ascii = &raw_name[..nul_pos];
    let enc = &raw_name[nul_pos + 1..];
    if enc.is_empty() {
        return String::from_utf8_lossy(ascii).replace('\\', "/");
    }

    let high_byte = (enc[0] as u16) << 8;
    let mut enc_pos = 1usize;
    let mut name_pos = 0usize;
    let mut flag_bits = 0u8;
    let mut flags = 0u8;
    let mut utf16: Vec<u16> = Vec::with_capacity(ascii.len() + 16);

    while enc_pos < enc.len() {
        if flag_bits == 0 {
            flags = enc[enc_pos];
            enc_pos += 1;
            flag_bits = 8;
        }
        match flags >> 6 {
            0 => {
                if enc_pos >= enc.len() {
                    break;
                }
                utf16.push(enc[enc_pos] as u16);
                enc_pos += 1;
            }
            1 => {
                if enc_pos >= enc.len() {
                    break;
                }
                utf16.push(high_byte | (enc[enc_pos] as u16));
                enc_pos += 1;
            }
            2 => {
                if enc_pos + 1 >= enc.len() {
                    break;
                }
                let lo = enc[enc_pos] as u16;
                let hi = enc[enc_pos + 1] as u16;
                utf16.push((hi << 8) | lo);
                enc_pos += 2;
            }
            _ => {
                if enc_pos >= enc.len() {
                    break;
                }
                let mut length = enc[enc_pos] as usize;
                enc_pos += 1;
                if (length & 0x80) != 0 {
                    if enc_pos >= enc.len() {
                        break;
                    }
                    let correction = enc[enc_pos];
                    enc_pos += 1;
                    let cnt = (length & 0x7F) + 2;
                    for _ in 0..cnt {
                        if name_pos >= ascii.len() {
                            break;
                        }
                        let lo = ascii[name_pos].wrapping_add(correction) as u16;
                        utf16.push(high_byte | lo);
                        name_pos += 1;
                    }
                } else {
                    length += 2;
                    for _ in 0..length {
                        if name_pos >= ascii.len() {
                            break;
                        }
                        utf16.push(ascii[name_pos] as u16);
                        name_pos += 1;
                    }
                }
            }
        }
        flags <<= 2;
        flag_bits -= 2;
    }

    if utf16.is_empty() {
        String::from_utf8_lossy(ascii).replace('\\', "/")
    } else {
        String::from_utf16_lossy(&utf16).replace('\\', "/")
    }
}

// Standard RAR 2.9 / 2.0 length & distance tables
const LDECODE: [usize; 28] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128,
    160, 192, 224,
];
const LBITS: [usize; 28] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5,
];
const SDDECODE: [usize; 8] = [0, 4, 8, 16, 32, 64, 128, 192];
const SDBITS: [usize; 8] = [2, 2, 3, 4, 5, 6, 6, 6];

const fn build_rar29_dist_tables() -> ([usize; 60], [usize; 60]) {
    let mut ddecode = [0usize; 60];
    let mut dbits = [0usize; 60];
    let mut dist = 0usize;
    let mut slot = 0usize;
    let dist_counts: [usize; 19] = [4, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 14, 0, 12];
    let mut bit_len = 0usize;
    while bit_len < dist_counts.len() {
        let mut c = 0usize;
        while c < dist_counts[bit_len] && slot < 60 {
            ddecode[slot] = dist;
            dbits[slot] = bit_len;
            dist += 1usize << bit_len;
            slot += 1;
            c += 1;
        }
        bit_len += 1;
    }
    (ddecode, dbits)
}

const RAR29_DIST_TABLES: ([usize; 60], [usize; 60]) = build_rar29_dist_tables();

const DDECODE20: [usize; 48] = [
    0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536,
    2048, 3072, 4096, 6144, 8192, 12288, 16384, 24576, 32768, 49152, 65536, 98304, 131072, 196608,
    262144, 327680, 393216, 458752, 524288, 589824, 655360, 720896, 786432, 851968, 917504, 983040,
];
const DBITS20: [usize; 48] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13, 14, 14, 15, 15, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
];

/// Stateful streaming RAR 2.9 / RAR 3.x / RAR 4.x (`UnpVer == 29`) LZ77 + Canonical Huffman decoder
/// with a fixed 4 MiB circular sliding window supporting solid archives across consecutive files.
pub struct Rar29Decoder {
    window: SlidingWindow,
    old_table: [u8; 404],
    main_tbl: CanonHuff,
    dist_tbl: CanonHuff,
    low_dist_tbl: CanonHuff,
    rep_len_tbl: CanonHuff,
    tables_ready: bool,
    old_dist: [usize; 4],
    last_dist: usize,
    last_length: usize,
    low_dist_rep_count: usize,
    prev_low_dist: usize,
}

impl Default for Rar29Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Rar29Decoder {
    pub fn new() -> Self {
        Self::with_window_size(RAR29_WINDOW_SIZE)
    }

    pub(crate) fn with_window_size(window_size: usize) -> Self {
        let size = window_size
            .next_power_of_two()
            .clamp(WINDOW_FLUSH_THRESHOLD * 2, RAR29_WINDOW_SIZE);
        Self {
            window: SlidingWindow::new(size),
            old_table: [0u8; 404],
            main_tbl: CanonHuff::default(),
            dist_tbl: CanonHuff::default(),
            low_dist_tbl: CanonHuff::default(),
            rep_len_tbl: CanonHuff::default(),
            tables_ready: false,
            old_dist: [0; 4],
            last_dist: 0,
            last_length: 0,
            low_dist_rep_count: 0,
            prev_low_dist: 0,
        }
    }

    pub fn decode_file(
        &mut self,
        compressed: &[u8],
        unpacked_size: usize,
        solid: bool,
    ) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(unpacked_size);
        let mut br = MsbBitReader::new(compressed);
        self.decode_from_bits(&mut br, unpacked_size as u64, solid, &mut out)?;
        Ok(out)
    }

    /// Stream-decompress a RAR 2.9 / 3.x / 4.x entry from `reader` directly into `out`
    /// with O(1) bounded memory (4 MiB sliding window + 64 KiB read buffer).
    pub fn decode_to_writer<R: Read, W: Write>(
        &mut self,
        reader: R,
        unpacked_size: u64,
        solid: bool,
        out: &mut W,
    ) -> Result<u64> {
        let mut br = StreamingBitReader::new(reader);
        self.decode_from_bits(&mut br, unpacked_size, solid, out)
    }

    fn decode_from_bits<B: BitSource, W: Write>(
        &mut self,
        br: &mut B,
        unpacked_size: u64,
        solid: bool,
        out: &mut W,
    ) -> Result<u64> {
        if unpacked_size == 0 {
            return Ok(0);
        }
        self.window.ensure_allocated();
        if !solid {
            self.window.reset();
            self.old_table = [0u8; 404];
            self.tables_ready = false;
            self.old_dist = [0; 4];
            self.last_dist = 0;
            self.last_length = 0;
            self.low_dist_rep_count = 0;
            self.prev_low_dist = 0;
        }

        let (ref ddecode, ref dbits) = RAR29_DIST_TABLES;
        let mut produced = 0u64;

        if !self.tables_ready {
            self.read_tables29(br)?;
        }

        while produced < unpacked_size {
            let mut sym = self.main_tbl.decode(br)? as usize;
            if sym < 256 {
                let win = &mut self.window;
                let max_run = (unpacked_size - produced)
                    .min((WINDOW_FLUSH_THRESHOLD - win.pending) as u64)
                    .min((win.size - win.write_pos) as u64) as usize;
                let mut wp = win.write_pos;
                let end_wp = wp + max_run;
                win.buf[wp] = sym as u8;
                wp += 1;
                let rem_slice = &mut win.buf[wp..end_wp];
                // SAFETY: `MaybeUninit<u8>` is layout-compatible with `u8` and `decode_fast_literals`
                // only writes initialized bytes into `rem_slice`.
                let uninit = unsafe {
                    std::slice::from_raw_parts_mut(
                        rem_slice.as_mut_ptr().cast::<std::mem::MaybeUninit<u8>>(),
                        rem_slice.len(),
                    )
                };
                let (fast_n, mut next_sym) =
                    self.main_tbl.decode_fast_literals(br, uninit, usize::MAX)?;
                wp += fast_n;
                if next_sym.is_none() {
                    while wp < end_wp {
                        let s = self.main_tbl.decode(br)? as usize;
                        if s < 256 {
                            win.buf[wp] = s as u8;
                            wp += 1;
                        } else {
                            next_sym = Some(s);
                            break;
                        }
                    }
                }
                let written = wp - win.write_pos;
                win.write_pos = wp & win.mask;
                win.pending += written;
                win.total_written += written as u64;
                produced += written as u64;
                if win.pending >= WINDOW_FLUSH_THRESHOLD {
                    win.flush_to(out)?;
                }
                if let Some(s) = next_sym {
                    sym = s;
                } else {
                    continue;
                }
            }
            if sym == 256 {
                // End-of-block / table switch (ReadEndOfBlock)
                let bit0 = br.read_bits(1)?;
                if bit0 == 1 {
                    self.read_tables29(br)?;
                } else {
                    let bit1 = br.read_bits(1)?;
                    if bit1 != 0 {
                        self.tables_ready = false;
                    }
                    break;
                }
            } else if sym == 257 {
                return Err(NzbError::Archive(
                    "RAR4 VM filter bytecode block encountered".into(),
                ));
            } else if sym == 258 {
                if self.last_length != 0 {
                    produced += self.window.copy_match(
                        self.last_dist,
                        self.last_length,
                        unpacked_size - produced,
                        out,
                    )?;
                }
            } else if (259..263).contains(&sym) {
                let idx = sym - 259; // 0 = most recent, 1 = 2nd, 2 = 3rd, 3 = 4th
                let dist = self.old_dist[idx];
                for k in (1..=idx).rev() {
                    self.old_dist[k] = self.old_dist[k - 1];
                }
                self.old_dist[0] = dist;

                let len_slot = self.rep_len_tbl.decode(br)? as usize;
                let mut length = LDECODE[len_slot] + 2;
                let lbits = LBITS[len_slot];
                if lbits > 0 {
                    length += br.read_bits(lbits)? as usize;
                }
                self.last_dist = dist;
                self.last_length = length;
                produced += self
                    .window
                    .copy_match(dist, length, unpacked_size - produced, out)?;
            } else if (263..271).contains(&sym) {
                let sd_idx = sym - 263;
                let mut dist = SDDECODE[sd_idx] + 1;
                let sdb = SDBITS[sd_idx];
                if sdb > 0 {
                    dist += br.read_bits(sdb)? as usize;
                }
                self.insert_old_dist(dist);
                self.last_dist = dist;
                self.last_length = 2;
                produced += self
                    .window
                    .copy_match(dist, 2, unpacked_size - produced, out)?;
            } else if (271..299).contains(&sym) {
                let len_slot = sym - 271;
                let mut length = LDECODE[len_slot] + 3;
                let lbits = LBITS[len_slot];
                if lbits > 0 {
                    length += br.read_bits(lbits)? as usize;
                }
                let dist_slot = self.dist_tbl.decode(br)? as usize;
                let mut dist = ddecode[dist_slot] + 1;
                let bits = dbits[dist_slot];
                if bits > 0 {
                    if dist_slot > 9 {
                        if bits > 4 {
                            dist += (br.read_bits(bits - 4)? as usize) << 4;
                        }
                        if self.low_dist_rep_count > 0 {
                            self.low_dist_rep_count -= 1;
                            dist += self.prev_low_dist;
                        } else {
                            let ld = self.low_dist_tbl.decode(br)? as usize;
                            if ld == 16 {
                                self.low_dist_rep_count = 15;
                                dist += self.prev_low_dist;
                            } else {
                                dist += ld;
                                self.prev_low_dist = ld;
                            }
                        }
                    } else {
                        dist += br.read_bits(bits)? as usize;
                    }
                }
                if dist >= 0x2000 {
                    length += 1;
                    if dist >= 0x40000 {
                        length += 1;
                    }
                }
                self.insert_old_dist(dist);
                self.last_dist = dist;
                self.last_length = length;
                produced += self
                    .window
                    .copy_match(dist, length, unpacked_size - produced, out)?;
            } else {
                return Err(NzbError::Archive(format!(
                    "Invalid RAR 2.9 main symbol {sym}"
                )));
            }
        }

        self.window.flush_to(out)?;
        if produced != unpacked_size {
            return Err(NzbError::Archive(format!(
                "RAR 2.9 decompressed length mismatch: expected {unpacked_size}, got {produced}"
            )));
        }
        Ok(produced)
    }

    fn insert_old_dist(&mut self, dist: usize) {
        self.old_dist[3] = self.old_dist[2];
        self.old_dist[2] = self.old_dist[1];
        self.old_dist[1] = self.old_dist[0];
        self.old_dist[0] = dist;
    }

    fn read_tables29<B: BitSource>(&mut self, br: &mut B) -> Result<()> {
        const NC: usize = 299;
        const DC: usize = 60;
        const LDC: usize = 17;
        const RC: usize = 28;
        const BC: usize = 20;
        const TOTAL: usize = NC + DC + LDC + RC; // 404

        br.align_byte()?;
        let is_ppmd = br.read_bits(1)? != 0;
        if is_ppmd {
            return Err(NzbError::Archive(
                "RAR 2.9 PPMd sub-block not supported in pure-Rust LZ decoder".into(),
            ));
        }

        self.low_dist_rep_count = 0;
        self.prev_low_dist = 0;
        let keep_old = br.read_bits(1)? != 0;
        if !keep_old {
            self.old_table = [0u8; TOTAL];
        }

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

        let pre_tbl = CanonHuff::from_lengths(&bit_lengths)?;
        let mut table = [0u8; TOTAL];
        let mut idx = 0usize;
        while idx < TOTAL {
            let sym = pre_tbl.decode(br)? as usize;
            if sym < 16 {
                table[idx] = (self.old_table[idx] + sym as u8) & 15;
                idx += 1;
            } else if sym < 18 {
                let rep = if sym == 16 {
                    br.read_bits(3)? as usize + 3
                } else {
                    br.read_bits(7)? as usize + 11
                };
                if idx == 0 {
                    return Err(NzbError::Archive(
                        "Invalid RAR 2.9 Huffman repeat at index 0".into(),
                    ));
                }
                let prev = table[idx - 1];
                for _ in 0..rep.min(TOTAL - idx) {
                    table[idx] = prev;
                    idx += 1;
                }
            } else {
                let rep = if sym == 18 {
                    br.read_bits(3)? as usize + 3
                } else {
                    br.read_bits(7)? as usize + 11
                };
                for _ in 0..rep.min(TOTAL - idx) {
                    table[idx] = 0;
                    idx += 1;
                }
            }
        }

        self.old_table = table;
        self.main_tbl = CanonHuff::from_lengths(&table[0..NC])?;
        self.dist_tbl = CanonHuff::from_lengths(&table[NC..NC + DC])?;
        self.low_dist_tbl = CanonHuff::from_lengths(&table[NC + DC..NC + DC + LDC])?;
        self.rep_len_tbl = CanonHuff::from_lengths(&table[NC + DC + LDC..TOTAL])?;
        self.tables_ready = true;
        Ok(())
    }
}

/// Stateful streaming RAR 2.0 / RAR 2.6 (`UnpVer == 20` or `26`) LZ77 + Canonical Huffman decoder
/// with a fixed 1 MiB circular sliding window and spec-accurate circular `old_dist` ring buffer.
pub struct Rar20Decoder {
    window: SlidingWindow,
    old_table: [u8; 374],
    main_tbl: CanonHuff,
    dist_tbl: CanonHuff,
    rep_tbl: CanonHuff,
    tables_ready: bool,
    old_dist: [usize; 4],
    old_dist_ptr: usize,
    last_dist: usize,
    last_length: usize,
}

impl Default for Rar20Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Rar20Decoder {
    pub fn new() -> Self {
        Self {
            window: SlidingWindow::new(RAR20_WINDOW_SIZE),
            old_table: [0u8; 374],
            main_tbl: CanonHuff::default(),
            dist_tbl: CanonHuff::default(),
            rep_tbl: CanonHuff::default(),
            tables_ready: false,
            old_dist: [0; 4],
            old_dist_ptr: 0,
            last_dist: 0,
            last_length: 0,
        }
    }

    pub fn decode_file(
        &mut self,
        compressed: &[u8],
        unpacked_size: usize,
        solid: bool,
    ) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(unpacked_size);
        self.decode_to_writer(
            Cursor::new(compressed),
            unpacked_size as u64,
            solid,
            &mut out,
        )?;
        Ok(out)
    }

    /// Stream-decompress a RAR 2.0 / 2.6 entry from `reader` directly into `out`
    /// with O(1) bounded memory (1 MiB sliding window + 64 KiB read buffer).
    pub fn decode_to_writer<R: Read, W: Write>(
        &mut self,
        reader: R,
        unpacked_size: u64,
        solid: bool,
        out: &mut W,
    ) -> Result<u64> {
        self.window.ensure_allocated();
        if !solid {
            self.window.reset();
            self.old_table = [0u8; 374];
            self.tables_ready = false;
            self.old_dist = [0; 4];
            self.old_dist_ptr = 0;
            self.last_dist = 0;
            self.last_length = 0;
        }
        if unpacked_size == 0 {
            return Ok(0);
        }

        let mut br = StreamingBitReader::new(reader);
        let mut produced = 0u64;

        // RAR 2.0 `Unpack20(solid)`: non-solid files always read fresh Huffman tables;
        // solid files continue using the previous file's tables until symbol 269 reloads them
        // (with a `!self.tables_ready` guard in case the first file has the solid flag set).
        if !solid || !self.tables_ready {
            self.read_tables20(&mut br)?;
        }

        while produced < unpacked_size {
            let sym = self.main_tbl.decode(&mut br)? as usize;
            if sym < 256 {
                self.window.push_byte(sym as u8, out)?;
                produced += 1;
            } else if sym == 269 {
                self.read_tables20(&mut br)?;
            } else if sym == 256 {
                // Repeat last match; RAR 2.0 CopyString20 records (last_dist, last_length)
                // into the circular old_dist ring buffer on every copy, including sym 256.
                if self.last_length > 0 {
                    let dist = self.last_dist;
                    let length = self.last_length;
                    produced += self.copy_string20(dist, length, unpacked_size - produced, out)?;
                }
            } else if (257..261).contains(&sym) {
                // Circular ring-buffer lookup: (old_dist_ptr - (sym - 256)) & 3
                let dist = self.old_dist[self.old_dist_ptr.wrapping_sub(sym - 256) & 3];
                let len_slot = self.rep_tbl.decode(&mut br)? as usize;
                let mut length = LDECODE[len_slot] + 2;
                if LBITS[len_slot] > 0 {
                    length += br.read_bits(LBITS[len_slot])? as usize;
                }
                if dist >= 0x101 {
                    length += 1;
                    if dist >= 0x2000 {
                        length += 1;
                        if dist >= 0x40000 {
                            length += 1;
                        }
                    }
                }
                produced += self.copy_string20(dist, length, unpacked_size - produced, out)?;
            } else if (261..269).contains(&sym) {
                let sd_idx = sym - 261;
                let mut dist = SDDECODE[sd_idx] + 1;
                if SDBITS[sd_idx] > 0 {
                    dist += br.read_bits(SDBITS[sd_idx])? as usize;
                }
                produced += self.copy_string20(dist, 2, unpacked_size - produced, out)?;
            } else if (270..298).contains(&sym) {
                let len_slot = sym - 270;
                let mut length = LDECODE[len_slot] + 3;
                if LBITS[len_slot] > 0 {
                    length += br.read_bits(LBITS[len_slot])? as usize;
                }
                let dist_slot = self.dist_tbl.decode(&mut br)? as usize;
                let mut dist = DDECODE20[dist_slot] + 1;
                if DBITS20[dist_slot] > 0 {
                    dist += br.read_bits(DBITS20[dist_slot])? as usize;
                }
                if dist >= 0x2000 {
                    length += 1;
                    if dist >= 0x40000 {
                        length += 1;
                    }
                }
                produced += self.copy_string20(dist, length, unpacked_size - produced, out)?;
            } else {
                return Err(NzbError::Archive(format!("Invalid RAR 2.0 symbol {sym}")));
            }
        }

        self.window.flush_to(out)?;
        if produced != unpacked_size {
            return Err(NzbError::Archive(format!(
                "RAR 2.0 decompressed length mismatch: expected {unpacked_size}, got {produced}"
            )));
        }
        Ok(produced)
    }

    #[inline]
    fn copy_string20<W: Write>(
        &mut self,
        dist: usize,
        length: usize,
        remaining: u64,
        out: &mut W,
    ) -> Result<u64> {
        self.last_dist = dist;
        self.old_dist[self.old_dist_ptr & 3] = dist;
        self.old_dist_ptr = self.old_dist_ptr.wrapping_add(1);
        self.last_length = length;
        self.window.copy_match(dist, length, remaining, out)
    }

    fn read_tables20<B: BitSource>(&mut self, br: &mut B) -> Result<()> {
        const NC20: usize = 298;
        const DC20: usize = 48;
        const RC20: usize = 28;
        const BC20: usize = 19;
        const TOTAL20: usize = NC20 + DC20 + RC20; // 374

        // Note: RAR 2.0 ReadTables20 does NOT byte-align mid-stream (at start of file bit_pos is 0).
        self.tables_ready = false;
        let is_audio = br.read_bits(1)? != 0;
        if is_audio {
            return Err(NzbError::Archive(
                "RAR 2.0 audio block not supported".into(),
            ));
        }
        let keep_old = br.read_bits(1)? != 0;
        if !keep_old {
            self.old_table = [0u8; TOTAL20];
        }
        let mut bit_lengths = [0u8; BC20];
        for b in &mut bit_lengths {
            *b = br.read_bits(4)? as u8;
        }
        let pre = CanonHuff::from_lengths(&bit_lengths)?;
        let mut table = [0u8; TOTAL20];
        let mut idx = 0usize;
        while idx < TOTAL20 {
            let sym = pre.decode(br)? as usize;
            if sym < 16 {
                table[idx] = (self.old_table[idx] + sym as u8) & 15;
                idx += 1;
            } else if sym == 16 {
                let rep = br.read_bits(2)? as usize + 3;
                if idx == 0 {
                    return Err(NzbError::Archive("Invalid RAR 2.0 repeat at 0".into()));
                }
                let prev = table[idx - 1];
                for _ in 0..rep.min(TOTAL20 - idx) {
                    table[idx] = prev;
                    idx += 1;
                }
            } else {
                let rep = if sym == 17 {
                    br.read_bits(3)? as usize + 3
                } else {
                    br.read_bits(7)? as usize + 11
                };
                for _ in 0..rep.min(TOTAL20 - idx) {
                    table[idx] = 0;
                    idx += 1;
                }
            }
        }
        self.old_table = table;
        self.main_tbl = CanonHuff::from_lengths(&table[0..NC20])?;
        self.dist_tbl = CanonHuff::from_lengths(&table[NC20..NC20 + DC20])?;
        self.rep_tbl = CanonHuff::from_lengths(&table[NC20 + DC20..TOTAL20])?;
        self.tables_ready = true;
        Ok(())
    }
}

/// Pure-Rust RAR 2.0 (`UnpVer == 20`) LZ77 + Canonical Huffman one-shot decoder.
pub fn decompress_rar20_stream(compressed: &[u8], unpacked_size: usize) -> Result<Vec<u8>> {
    let mut dec = Rar20Decoder::new();
    dec.decode_file(compressed, unpacked_size, false)
}

/// Encode bytes into a 100% spec-compliant RAR 2.9 (`UnpVer == 29`) LZ77 + Canonical Huffman stream
/// (verifiable by independent RAR4 unpackers such as `bsdtar`/`libarchive` and `unrar`).
pub fn compress_rar29_stream(data: &[u8]) -> Vec<u8> {
    const NC: usize = 299;
    const DC: usize = 60;
    const LDC: usize = 17;
    const RC: usize = 28;

    let mut out = Vec::new();
    let mut cur = 0u8;
    let mut bits_in = 0u8;
    let mut write_bits = |val: u32, n: usize| {
        for i in (0..n).rev() {
            cur = (cur << 1) | (((val >> i) & 1) as u8);
            bits_in += 1;
            if bits_in == 8 {
                out.push(cur);
                cur = 0;
                bits_in = 0;
            }
        }
    };

    // Header: bit0 = 0 (LZ mode), bit1 = 0 (reset old_table)
    write_bits(0, 1);
    write_bits(0, 1);

    // Pre-code lengths (20 x 4 bits): 8 symbols (0, 3, 4, 8, 9, 16, 18, 19) get length 3 -> Kraft sum = 8/8 = 1.0
    let mut pre_lens = [0u8; 20];
    for &s in &[0usize, 3, 4, 8, 9, 16, 18, 19] {
        pre_lens[s] = 3;
    }
    for &l in &pre_lens {
        write_bits(l as u32, 4);
    }

    let write_pre = |w: &mut dyn FnMut(u32, usize), sym: usize| {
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
        w(code, 3);
    };
    let write_zeros = |w: &mut dyn FnMut(u32, usize), mut count: usize| {
        while count >= 11 {
            let chunk = count.min(138);
            write_pre(w, 19);
            w((chunk - 11) as u32, 7);
            count -= chunk;
        }
        while count >= 3 {
            let chunk = count.min(10);
            write_pre(w, 18);
            w((chunk - 3) as u32, 3);
            count -= chunk;
        }
        for _ in 0..count {
            write_pre(w, 0);
        }
    };

    // Main table (299) with exact Kraft sum 1.0:
    // 0..248 -> len 8 (codes 0x00..=0xF7)
    // 248..256 -> len 9 (codes 0x1F0..=0x1F7)
    // 256 -> len 9 (code 0x1F8, end-of-block)
    // 257..271 -> len 0 (14 zeros)
    // 271..278 -> len 9 (codes 0x1F9..=0x1FF -> match lengths 3..=9)
    // 278..299 -> len 0 (21 zeros)
    for _ in 0..248 {
        write_pre(&mut write_bits, 8);
    }
    for _ in 0..9 {
        write_pre(&mut write_bits, 9);
    }
    write_zeros(&mut write_bits, 14);
    for _ in 0..7 {
        write_pre(&mut write_bits, 9);
    }
    write_zeros(&mut write_bits, NC - 278);

    // Dist table (60): 0..16 -> len 4 (codes 0..15, Kraft sum = 16/16 = 1.0), 16..60 -> len 0
    for _ in 0..16 {
        write_pre(&mut write_bits, 4);
    }
    write_zeros(&mut write_bits, DC - 16);

    // Low dist table (17): 0..16 -> len 4 (codes 0..15, Kraft sum = 16/16 = 1.0), 16 -> len 0
    for _ in 0..16 {
        write_pre(&mut write_bits, 4);
    }
    write_zeros(&mut write_bits, LDC - 16);

    // Rep len table (28): 0..8 -> len 3 (Kraft sum = 8/8 = 1.0), 8..28 -> len 0
    for _ in 0..8 {
        write_pre(&mut write_bits, 3);
    }
    write_zeros(&mut write_bits, RC - 8);

    let (ref ddecode, ref dbits) = RAR29_DIST_TABLES;

    // Greedy LZ77 over recent window up to 256 bytes (dist 1..=256, len 3..=9)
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
            // sym 271..=277 -> canonical code 0x1F9..=0x1FF (9 bits, length = 3 + slot)
            let len_slot = best_len - 3;
            write_bits((0x1F9 + len_slot) as u32, 9);

            // Find dist_slot in 0..16 such that ddecode[slot] <= best_dist - 1
            let d0 = best_dist - 1;
            let mut slot = 0usize;
            for s in 0..16 {
                let hi = ddecode[s] + (1usize << dbits[s]);
                if d0 >= ddecode[s] && d0 < hi {
                    slot = s;
                    break;
                }
            }
            write_bits(slot as u32, 4);
            let bits = dbits[slot];
            let extra = d0 - ddecode[slot];
            if bits > 0 {
                if slot > 9 {
                    if bits > 4 {
                        write_bits((extra >> 4) as u32, bits - 4);
                    }
                    write_bits((extra & 0xF) as u32, 4);
                } else {
                    write_bits(extra as u32, bits);
                }
            }
            pos += best_len;
        } else {
            let b = data[pos];
            if b < 248 {
                write_bits(b as u32, 8);
            } else {
                write_bits((0x1F0 + (b as usize - 248)) as u32, 9);
            }
            pos += 1;
        }
    }

    // Emit end-of-file marker: sym 256 (code 0x1F8, 9 bits), bit0 = 0, bit1 = 1
    write_bits(0x1F8, 9);
    write_bits(0, 1);
    write_bits(1, 1);

    if bits_in > 0 {
        out.push(cur << (8 - bits_in));
    }
    out
}

#[cfg(test)]
#[path = "tests_lz.rs"]
pub(crate) mod tests;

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
