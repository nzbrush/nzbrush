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
    /// Peek the next 15 bits left-aligned in bits `14..0` (zero-padded past EOF).
    fn peek15(&mut self) -> Result<u32>;
    /// Consume `n` (`1..=15`) previously peeked bits, returning EOF error if fewer than `n` valid bits remained.
    fn consume_bits(&mut self, n: usize) -> Result<()>;
    fn align_byte(&mut self) -> Result<()>;
}

/// 64-bit register bitstream reader over a borrowed slice (MSB-first, matching RAR 2.0 / 2.9 / 5.0 wire order).
pub(crate) struct MsbBitReader<'a> {
    data: &'a [u8],
    pub bit_pos: usize,
    total_bits: usize,
    win_byte: usize,
    raw64: u64,
}

impl<'a> MsbBitReader<'a> {
    #[inline]
    pub fn new(data: &'a [u8]) -> Self {
        let mut reader = Self {
            data,
            bit_pos: 0,
            total_bits: data.len() * 8,
            win_byte: 0,
            raw64: 0,
        };
        reader.reload_at(0);
        reader
    }

    #[inline(always)]
    fn reload_at(&mut self, bpos: usize) {
        self.win_byte = bpos;
        let rem = self.data.len().saturating_sub(bpos);
        if rem >= 8 {
            self.raw64 = u64::from_be_bytes(self.data[bpos..bpos + 8].try_into().unwrap());
        } else {
            let mut tmp = [0u8; 8];
            if rem > 0 {
                tmp[..rem].copy_from_slice(&self.data[bpos..bpos + rem]);
            }
            self.raw64 = u64::from_be_bytes(tmp);
        }
    }
}

impl BitSource for MsbBitReader<'_> {
    #[inline(always)]
    fn peek15(&mut self) -> Result<u32> {
        let mut rel = self.bit_pos.wrapping_sub(self.win_byte << 3);
        if rel > 49 {
            self.reload_at(self.bit_pos >> 3);
            rel = self.bit_pos & 7;
        }
        Ok(((self.raw64 << rel) >> 49) as u32)
    }

    #[inline(always)]
    fn consume_bits(&mut self, n: usize) -> Result<()> {
        if self.bit_pos + n > self.total_bits {
            return Err(NzbError::Archive("Unexpected EOF in RAR bitstream".into()));
        }
        self.bit_pos += n;
        Ok(())
    }

    #[inline]
    fn align_byte(&mut self) -> Result<()> {
        let rem = self.bit_pos & 7;
        if rem != 0 {
            self.bit_pos += 8 - rem;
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
        if self.bit_pos + n > self.total_bits {
            return Err(NzbError::Archive("Unexpected EOF in RAR bitstream".into()));
        }
        let mut rel = self.bit_pos.wrapping_sub(self.win_byte << 3);
        if rel + n > 64 {
            self.reload_at(self.bit_pos >> 3);
            rel = self.bit_pos & 7;
        }
        let val = ((self.raw64 << rel) >> (64 - n)) as u32;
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
    total_bits: u64,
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
            total_bits: 0,
            eof: false,
        }
    }

    #[inline]
    fn refill(&mut self) -> Result<()> {
        if self.bit_cnt <= 32 && self.len - self.pos >= 4 {
            let next32 =
                u32::from_be_bytes(self.buf[self.pos..self.pos + 4].try_into().unwrap()) as u64;
            self.bit_buf |= next32 << (32 - self.bit_cnt);
            self.pos += 4;
            self.bit_cnt += 32;
            if self.bit_cnt <= 32 && self.len - self.pos >= 4 {
                let next32_b =
                    u32::from_be_bytes(self.buf[self.pos..self.pos + 4].try_into().unwrap())
                        as u64;
                self.bit_buf |= next32_b << (32 - self.bit_cnt);
                self.pos += 4;
                self.bit_cnt += 32;
            }
            return Ok(());
        }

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
                if self.bit_cnt <= 32 && self.len >= 4 {
                    let next32 = u32::from_be_bytes(self.buf[0..4].try_into().unwrap()) as u64;
                    self.bit_buf |= next32 << (32 - self.bit_cnt);
                    self.pos = 4;
                    self.bit_cnt += 32;
                    continue;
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
    fn peek15(&mut self) -> Result<u32> {
        if self.bit_cnt < 15 {
            self.refill()?;
        }
        Ok((self.bit_buf >> 49) as u32)
    }

    #[inline(always)]
    fn consume_bits(&mut self, n: usize) -> Result<()> {
        if (self.bit_cnt as usize) < n {
            return Err(NzbError::Archive("Unexpected EOF in RAR bitstream".into()));
        }
        self.bit_buf <<= n;
        self.bit_cnt -= n as u32;
        self.total_bits += n as u64;
        Ok(())
    }

    #[inline]
    fn align_byte(&mut self) -> Result<()> {
        let rem = (self.total_bits & 7) as usize;
        if rem != 0 {
            let _ = self.read_bits(8 - rem)?;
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
            self.refill()?;
            if (self.bit_cnt as usize) < n {
                return Err(NzbError::Archive("Unexpected EOF in RAR bitstream".into()));
            }
        }
        let val = (self.bit_buf >> (64 - n)) as u32;
        self.bit_buf <<= n;
        self.bit_cnt -= n as u32;
        self.total_bits += n as u64;
        Ok(val)
    }
}

const FAST_HUFF_BITS: usize = 10;
const FAST_HUFF_SIZE: usize = 1 << FAST_HUFF_BITS;
const MAX_HUFF_SYMBOLS: usize = 320;

/// Fast flat canonical Huffman table supporting up to 15-bit codes with a 10-bit (4 KiB L1-resident)
/// single-lookup prefix table and zero-loop 15-bit peek resolution for 11..=15-bit codes.
#[derive(Clone)]
pub(crate) struct CanonHuff {
    max_len: usize,
    count: [u32; 16],
    first_code: [u32; 16],
    first_sym: [usize; 16],
    symbols: [u16; MAX_HUFF_SYMBOLS],
    /// Packed `(symbol as u32) | ((bit_len as u32) << 16)`; `0` means `bit_len > 10` or unmapped.
    fast: [u32; FAST_HUFF_SIZE],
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
        let mut fast = [0u32; FAST_HUFF_SIZE];
        for bits in 1..=max_len.min(FAST_HUFF_BITS) {
            let shift = FAST_HUFF_BITS - bits;
            let span = 1usize << shift;
            let base_code = first_code[bits] as usize;
            let base_sym = first_sym[bits];
            for j in 0..count[bits] as usize {
                let start = ((base_code + j) << shift).min(FAST_HUFF_SIZE);
                let end = (start + span).min(FAST_HUFF_SIZE);
                let packed = (symbols[base_sym + j] as u32) | ((bits as u32) << 16);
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
        let v15 = br.peek15()?;
        let entry = self.fast[(v15 >> (15 - FAST_HUFF_BITS)) as usize];
        let bits = (entry >> 16) as usize;
        if bits != 0 {
            br.consume_bits(bits)?;
            return Ok(entry as u16);
        }
        self.decode_long(br, v15)
    }

    #[cold]
    #[inline(never)]
    fn decode_long<B: BitSource>(&self, br: &mut B, v15: u32) -> Result<u16> {
        for len in (FAST_HUFF_BITS + 1)..=self.max_len {
            let cnt = self.count[len];
            if cnt > 0 {
                let c = v15 >> (15 - len);
                let fc = self.first_code[len];
                if c >= fc && c - fc < cnt {
                    br.consume_bits(len)?;
                    return Ok(self.symbols[self.first_sym[len] + (c - fc) as usize]);
                }
            }
        }
        Err(NzbError::Archive(
            "Invalid canonical Huffman code in RAR4 stream".into(),
        ))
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
        if !self.buf.is_empty() {
            self.buf.fill(0);
        }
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
        Self {
            window: SlidingWindow::new(RAR29_WINDOW_SIZE),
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
        self.decode_to_writer(Cursor::new(compressed), unpacked_size as u64, solid, &mut out)?;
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
        let mut br = StreamingBitReader::new(reader);
        let mut produced = 0u64;

        if !self.tables_ready {
            self.read_tables29(&mut br)?;
        }

        while produced < unpacked_size {
            let sym = self.main_tbl.decode(&mut br)? as usize;
            if sym < 256 {
                self.window.push_byte(sym as u8, out)?;
                produced += 1;
            } else if sym == 256 {
                // End-of-block / table switch (ReadEndOfBlock)
                let bit0 = br.read_bits(1)?;
                if bit0 == 1 {
                    self.read_tables29(&mut br)?;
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

                let len_slot = self.rep_len_tbl.decode(&mut br)? as usize;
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
                let dist_slot = self.dist_tbl.decode(&mut br)? as usize;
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
                            let ld = self.low_dist_tbl.decode(&mut br)? as usize;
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
        self.decode_to_writer(Cursor::new(compressed), unpacked_size as u64, solid, &mut out)?;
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
                    produced +=
                        self.copy_string20(dist, length, unpacked_size - produced, out)?;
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
            return Err(NzbError::Archive("RAR 2.0 audio block not supported".into()));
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
pub(crate) mod tests {
    use super::*;

    #[test]
    fn huffman_prefix_long_code_and_truncated_tail() {
        // Codes 0 (1 bit), 10 (2 bits) and 1100000000 (10 bits).
        let table = CanonHuff::from_lengths(&[1, 2, 10]).unwrap();
        let input = [0b01011000, 0, 0];
        let check = |reader: &mut MsbBitReader<'_>| {
            assert_eq!(table.decode(reader).unwrap(), 0);
            assert_eq!(table.decode(reader).unwrap(), 1);
            assert_eq!(table.decode(reader).unwrap(), 2);
        };
        check(&mut MsbBitReader::new(&input));
        let mut stream = StreamingBitReader::new(&input[..]);
        for symbol in [0, 1, 2] {
            assert_eq!(table.decode(&mut stream).unwrap(), symbol);
        }
        let mut short = MsbBitReader::new(&[0b11000000]);
        assert!(table.decode(&mut short).is_err());
        let mut tail = MsbBitReader::new(&[0]);
        tail.bit_pos = 7;
        assert_eq!(table.decode(&mut tail).unwrap(), 0);
        assert!(table.decode(&mut tail).is_err());
    }

    #[test]
    fn test_rar20_old_dist_ring_buffer_and_sym256_repeat() {
        // Construct a synthetic RAR 2.0 bitstream that exercises:
        // 1) literal bytes
        // 2) sym 297 (max length 257, dist 1)
        // 3) repeated sym 256 (repeat last match, populating all 4 slots of circular old_dist)
        // 4) sym 260 (4th slot of circular old_dist with rep_tbl length 112)
        // matching real-world RAR 2.0 -m3 output for 102,400 zero bytes.
        let mut bits = Vec::<bool>::new();
        let mut push_bits = |val: u32, n: usize| {
            for i in (0..n).rev() {
                bits.push(((val >> i) & 1) != 0);
            }
        };

        // is_audio = 0, keep_old = 0
        push_bits(0, 1);
        push_bits(0, 1);

        // BC19 bit lengths: syms 1, 3, 17, 18 get length 2 (canonical codes: 1->00, 3->01, 17->10, 18->11)
        let mut bc = [0u8; 19];
        bc[1] = 2;
        bc[3] = 2;
        bc[17] = 2;
        bc[18] = 2;
        for &l in &bc {
            push_bits(l as u32, 4);
        }

        let write_zeros = |pb: &mut dyn FnMut(u32, usize), mut cnt: usize| {
            while cnt >= 11 {
                let c = cnt.min(138);
                pb(3, 2); // sym 18
                pb((c - 11) as u32, 7);
                cnt -= c;
            }
            while cnt >= 3 {
                let c = cnt.min(10);
                pb(2, 2); // sym 17
                pb((c - 3) as u32, 3);
                cnt -= c;
            }
            assert_eq!(cnt, 0, "helper expects zero runs >= 3");
        };

        // Main table (298): 0->len 3, 256->len 1, 260->len 3, 269->len 3, 297->len 3
        push_bits(1, 2); // idx 0: len 3
        write_zeros(&mut push_bits, 255); // idx 1..256
        push_bits(0, 2); // idx 256: len 1
        write_zeros(&mut push_bits, 3); // idx 257..260
        push_bits(1, 2); // idx 260: len 3
        write_zeros(&mut push_bits, 8); // idx 261..269
        push_bits(1, 2); // idx 269: len 3
        write_zeros(&mut push_bits, 27); // idx 270..297
        push_bits(1, 2); // idx 297: len 3

        // Dist table (48): 0->len 1, 1->len 1, 2..48->0
        push_bits(0, 2);
        push_bits(0, 2);
        write_zeros(&mut push_bits, 46);

        // Rep table (28): 0->len 1, 1..22->0, 22->len 1, 23..28->0
        push_bits(0, 2);
        write_zeros(&mut push_bits, 21);
        push_bits(0, 2);
        write_zeros(&mut push_bits, 5);

        // Canonical codes in main_tbl: 256->0(1b), 0->100(3b), 260->101(3b), 269->110(3b), 297->111(3b)
        push_bits(0b100, 3); // literal 0x00
        push_bits(0b100, 3); // literal 0x00
        push_bits(0b111, 3); // sym 297 (len = 224 + 3 + extra5)
        push_bits(30, 5); // len = 257
        push_bits(0, 1); // dist_slot 0 -> dist = 1
        for _ in 0..397 {
            push_bits(0, 1); // sym 256 -> repeat (dist=1, len=257)
        }
        push_bits(0b101, 3); // sym 260 -> old_dist[(ptr - 4) & 3] == 1
        push_bits(1, 1); // rep_tbl slot 22 -> base 96 + 2 = 98, 4 extra bits
        push_bits(14, 4); // total len = 112 -> 2 + 398*257 + 112 = 102,400

        let mut payload = Vec::new();
        for chunk in bits.chunks(8) {
            let mut b = 0u8;
            for (i, &bit) in chunk.iter().enumerate() {
                if bit {
                    b |= 1 << (7 - i);
                }
            }
            payload.push(b);
        }

        let decoded = decompress_rar20_stream(&payload, 102_400).unwrap();
        assert_eq!(decoded.len(), 102_400);
        assert!(decoded.iter().all(|&b| b == 0));
    }

    #[test]
    fn test_rar20_solid_multifile_history_and_midstream_table_reload() {
        // Helper to pack MSB-first bits into bytes.
        let pack_bits = |bits: &[bool]| -> Vec<u8> {
            let mut out = Vec::new();
            for chunk in bits.chunks(8) {
                let mut b = 0u8;
                for (i, &bit) in chunk.iter().enumerate() {
                    if bit {
                        b |= 1 << (7 - i);
                    }
                }
                out.push(b);
            }
            out
        };
        let push_bits = |bits: &mut Vec<bool>, val: u32, n: usize| {
            for i in (0..n).rev() {
                bits.push(((val >> i) & 1) != 0);
            }
        };
        // Write a RAR 2.0 table block where pre-table uses 4 symbols (1, 3, 17, 18) of len 2:
        // canonical codes: 1 -> 00, 3 -> 01, 17 -> 10, 18 -> 11.
        // `lit_a` and `lit_b` get main_tbl len 3 along with 257, 269, 270 (and 256 gets len 1):
        // Kraft sum = 1/2 + 4*(1/8) = 1.0 (if 4 syms at len 3) -> let's use 8 syms at len 3 (Kraft = 8/8 = 1.0)!
        let write_table_block = |bits: &mut Vec<bool>, keep_old: bool, main_syms_len3: &[usize]| {
            assert_eq!(main_syms_len3.len(), 8);
            push_bits(bits, 0, 1); // is_audio = 0
            push_bits(bits, u32::from(keep_old), 1);

            let mut bc = [0u8; 19];
            bc[1] = 2; // code 00 -> len/delta 1
            bc[3] = 2; // code 01 -> len/delta 3
            bc[17] = 2; // code 10 -> zero run 3..10
            bc[18] = 2; // code 11 -> zero run 11..138
            for &l in &bc {
                push_bits(bits, l as u32, 4);
            }

            let write_zeros = |b: &mut Vec<bool>, mut cnt: usize| {
                while cnt >= 11 {
                    let c = cnt.min(138);
                    push_bits(b, 3, 2); // sym 18
                    push_bits(b, (c - 11) as u32, 7);
                    cnt -= c;
                }
                while cnt >= 3 {
                    let c = cnt.min(10);
                    push_bits(b, 2, 2); // sym 17
                    push_bits(b, (c - 3) as u32, 3);
                    cnt -= c;
                }
                assert_eq!(cnt, 0, "helper expects zero runs >= 3");
            };

            // Emit 298 main_tbl entries
            let mut pos = 0usize;
            for &sym in main_syms_len3 {
                assert!(sym >= pos);
                let gap = sym - pos;
                if gap > 0 {
                    write_zeros(bits, gap);
                }
                push_bits(bits, 1, 2); // pre-sym 3 -> len 3
                pos = sym + 1;
            }
            if pos < 298 {
                write_zeros(bits, 298 - pos);
            }

            // Dist table (48): 0 -> len 1 (dist 1), 6 -> len 1 (dist 9..12, 2 extra bits), rest 0
            push_bits(bits, 0, 2); // idx 0: len 1
            write_zeros(bits, 5); // idx 1..6
            push_bits(bits, 0, 2); // idx 6: len 1
            write_zeros(bits, 41); // idx 7..48

            // Rep table (28): 0 -> len 1 (len 2), 4 -> len 1 (len 6), rest 0
            push_bits(bits, 0, 2); // idx 0: len 1
            write_zeros(bits, 3); // idx 1..4
            push_bits(bits, 0, 2); // idx 4: len 1
            write_zeros(bits, 23); // idx 5..28
        };

        // Table 1 (8 symbols of len 3, canonical codes 000..111 in sorted symbol order):
        //   000: b'A' (65)
        //   001: b'E' (69)
        //   010: b'I' (73)
        //   011: b'O' (79)
        //   100: sym 256 (repeat last match)
        //   101: sym 257 (most recent old_dist + rep_tbl len)
        //   110: sym 269 (reload tables mid-stream)
        //   111: sym 270 (match len 3 + dist_tbl)
        let tbl1_syms = [65, 69, 73, 79, 256, 257, 269, 270];
        let mut f1_bits = Vec::new();
        write_table_block(&mut f1_bits, false, &tbl1_syms);
        // File 1 emits: "AEIO" + match(dist=1, len=3 => "OOO") + "AE" -> "AEIOOOOAE" (9 bytes)
        push_bits(&mut f1_bits, 0b000, 3); // 'A'
        push_bits(&mut f1_bits, 0b001, 3); // 'E'
        push_bits(&mut f1_bits, 0b010, 3); // 'I'
        push_bits(&mut f1_bits, 0b011, 3); // 'O'
        push_bits(&mut f1_bits, 0b111, 3); // sym 270 -> len 3
        push_bits(&mut f1_bits, 0, 1); // dist_slot 0 -> dist = 1 ('O' repeated 3x); old_dist[0]=1, last=(1,3)
        push_bits(&mut f1_bits, 0b000, 3); // 'A'
        push_bits(&mut f1_bits, 0b001, 3); // 'E'
        let f1_packed = pack_bits(&f1_bits);

        // File 2 (SOLID = true):
        // Starts WITHOUT a table header! Immediately reuses File 1's Huffman tables and window history:
        // 1) sym 270 (len 3) + dist_slot 6 (base 8+1=9, extra2=0 => dist=9) copies "AEI" from start of File 1!
        //    (Now last_dist = 9, last_length = 3, most recent old_dist = 9)
        // 2) sym 257 (most recent old_dist = 9) + rep_tbl slot 4 (len = 4+2 = 6) copies "OOOOAE" from File 1!
        // 3) sym 256 (repeat last match: dist=9, len=6) copies "AEIOOO"!
        // 4) sym 269 (mid-stream table reload with keep_old = false) switches literals to X, Y, Z, W:
        //    8 symbols of len 3: b'W'(87), b'X'(88), b'Y'(89), b'Z'(90), 256, 257, 269, 270 -> Wait: gap between 87,88,89,90 is 0!
        //    Use spaced literals (gap >= 3) so helper works cleanly: b'P'(80), b'T'(84), b'X'(88), b'\\'(92)
        // 5) Emit "PTX\\" using the reloaded table!
        let tbl2_syms = [80, 84, 88, 92, 256, 257, 269, 270];
        let mut f2_bits = Vec::new();
        push_bits(&mut f2_bits, 0b111, 3); // sym 270 (len 3)
        push_bits(&mut f2_bits, 1, 1); // dist_slot 6 -> DDECODE20[6]+1 = 9, 2 extra bits
        push_bits(&mut f2_bits, 0, 2); // extra = 0 -> dist = 9 -> copies "AEI"
        push_bits(&mut f2_bits, 0b101, 3); // sym 257 -> most recent old_dist (9)
        push_bits(&mut f2_bits, 1, 1); // rep_tbl slot 4 -> len = LDECODE[4]+2 = 6 -> copies "OOOOAE"
        push_bits(&mut f2_bits, 0b100, 3); // sym 256 -> repeat (dist=9, len=6) -> copies "AEIOOO"
        push_bits(&mut f2_bits, 0b110, 3); // sym 269 -> mid-stream ReadTables20()!
        write_table_block(&mut f2_bits, false, &tbl2_syms);
        push_bits(&mut f2_bits, 0b000, 3); // 'P'
        push_bits(&mut f2_bits, 0b001, 3); // 'T'
        push_bits(&mut f2_bits, 0b010, 3); // 'X'
        push_bits(&mut f2_bits, 0b011, 3); // '\\'
        let f2_packed = pack_bits(&f2_bits);

        let mut dec = Rar20Decoder::new();
        let out1 = dec.decode_file(&f1_packed, 9, false).unwrap();
        assert_eq!(out1, b"AEIOOOOAE");

        let out2 = dec.decode_file(&f2_packed, 3 + 6 + 6 + 4, true).unwrap();
        assert_eq!(out2, b"AEIOOOOAEAEIOOOPT X\\".iter().copied().filter(|&b| b != b' ').collect::<Vec<u8>>());

        // Verify a 0-byte non-solid file resets decoder state cleanly, and a subsequent
        // first solid file still loads initial tables safely via `!self.tables_ready`.
        let empty = dec.decode_file(&[], 0, false).unwrap();
        assert!(empty.is_empty());
        assert!(!dec.tables_ready);
        let out_first_solid = dec.decode_file(&f1_packed, 9, true).unwrap();
        assert_eq!(out_first_solid, b"AEIOOOOAE");
    }

    #[test]
    fn test_rar29_streaming_roundtrip_large_crossing_window_flush() {
        // Larger than 2x 64 KiB flush threshold to exercise circular window streaming flush
        let data: Vec<u8> = (0..5000u32)
            .flat_map(|i| format!("Row {i:05}: Streaming RAR29 circular sliding window test!\n").into_bytes())
            .collect();
        let compressed = compress_rar29_stream(&data);
        let mut dec = Rar29Decoder::new();
        let mut out = Vec::new();
        let produced = dec
            .decode_to_writer(Cursor::new(&compressed), data.len() as u64, false, &mut out)
            .unwrap();
        assert_eq!(produced as usize, data.len());
        assert_eq!(out, data);
    }

    #[test]
    fn test_canon_huff_10bit_fast_and_11_to_15bit_long_codes_across_64bit_boundaries() {
        // Complete Kraft=1.0 tree exercising 1, 2, 10, 11, 13, 15-bit codes:
        // len 1 (1): 1/2
        // len 2 (1): 1/4
        // len 3 (1): 3/4 + 1/8 = 7/8
        // len 10 (100): 7/8 + 100/1024 = 996/1024
        // len 11 (50): (1992 + 50)/2048 = 2042/2048
        // len 13 (20): (8168 + 20)/8192 = 8188/8192
        // len 15 (16): (32752 + 16)/32768 = 1.0
        let mut lengths = Vec::new();
        lengths.push(1u8);
        lengths.push(2u8);
        lengths.push(3u8);
        lengths.resize(lengths.len() + 100, 10);
        lengths.resize(lengths.len() + 50, 11);
        lengths.resize(lengths.len() + 20, 13);
        lengths.resize(lengths.len() + 16, 15);
        let huff = CanonHuff::from_lengths(&lengths).unwrap();

        // Build canonical encoder map from `huff`'s own lengths to pack a multi-word test stream
        let mut sym_code = vec![(0u32, 0u8); lengths.len()];
        let mut offsets = huff.first_sym;
        let mut next_code = huff.first_code;
        for (sym, &l) in lengths.iter().enumerate() {
            let len = l as usize;
            let c = next_code[len];
            next_code[len] += 1;
            offsets[len] += 1;
            sym_code[sym] = (c, l);
        }

        let sequence: Vec<u16> = (0..lengths.len() as u16)
            .chain((0..lengths.len() as u16).rev())
            .collect();
        let mut packed = Vec::new();
        let mut cur_byte = 0u8;
        let mut used = 0u8;
        let mut total_bits = 0usize;
        for &sym in &sequence {
            let (code, len) = sym_code[sym as usize];
            for b in (0..len).rev() {
                cur_byte = (cur_byte << 1) | (((code >> b) & 1) as u8);
                used += 1;
                total_bits += 1;
                if used == 8 {
                    packed.push(cur_byte);
                    cur_byte = 0;
                    used = 0;
                }
            }
        }
        if used > 0 {
            packed.push(cur_byte << (8 - used));
        }

        let mut msb = MsbBitReader::new(&packed);
        for &exp in &sequence {
            assert_eq!(huff.decode(&mut msb).unwrap(), exp);
        }
        assert_eq!(msb.bit_pos, total_bits);

        let mut sbr = StreamingBitReader::new(&packed[..]);
        for &exp in &sequence {
            assert_eq!(huff.decode(&mut sbr).unwrap(), exp);
        }

        // Truncated 15-bit code (only 8 bits present) must return EOF error
        let (c15, _) = sym_code[lengths.len() - 1];
        let trunc = [(c15 >> 7) as u8];
        let mut msb_trunc = MsbBitReader::new(&trunc);
        assert!(huff.decode(&mut msb_trunc).is_err());
        let mut sbr_trunc = StreamingBitReader::new(&trunc[..]);
        assert!(huff.decode(&mut sbr_trunc).is_err());
    }

    #[test]
    fn test_rar29_precode_sym16_3bit_repeat_and_prev_low_dist_reset() {
        let (stream, expected) = build_rar29_sym16_and_keep_old_fixture();
        let mut dec = Rar29Decoder::new();
        let decoded = dec.decode_file(&stream, expected.len(), false).unwrap();
        assert_eq!(decoded, expected);

        // Corrupting the compressed stream must still fail cleanly with an archive error.
        let mut bad = stream.clone();
        let flip_at = bad.len() / 2;
        bad[flip_at] ^= 0xFF;
        bad[flip_at + 1] ^= 0xAA;
        let mut dec_bad = Rar29Decoder::new();
        let bad_res = dec_bad.decode_file(&bad, expected.len(), false);
        assert!(
            bad_res.is_err() || bad_res.unwrap() != expected,
            "corrupted RAR4 stream must not silently decode to the original payload"
        );
    }

    /// Build a spec-compliant RAR 2.9 (`UnpVer == 29`) compressed stream exercising:
    /// - `sym == 16` 3-bit repeat counts (`3..=10`), which failed under the old 2-bit bug;
    /// - mid-stream table reload (`sym == 256`, `bit0 = 1`) with `keep_old = 1`;
    /// - `prev_low_dist = 0` reset across table reloads verified via `low_dist == 16`.
    pub(crate) fn build_rar29_sym16_and_keep_old_fixture() -> (Vec<u8>, Vec<u8>) {
        let mut out = Vec::new();
        let mut cur = 0u8;
        let mut bits_in = 0u8;
        let mut wb = |val: u32, n: usize| {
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
        let flush_align = |out: &mut Vec<u8>, cur: &mut u8, bits_in: &mut u8| {
            if *bits_in > 0 {
                out.push(*cur << (8 - *bits_in));
                *cur = 0;
                *bits_in = 0;
            }
        };

        // Block 1: is_ppmd = 0, keep_old = 0
        wb(0, 1);
        wb(0, 1);
        // Pre-table (20 x 4 bits): 8 symbols (0, 3, 4, 5, 8, 9, 16, 19) with length 3 -> Kraft = 1.0
        let mut pre = [0u8; 20];
        for &s in &[0usize, 3, 4, 5, 8, 9, 16, 19] {
            pre[s] = 3;
        }
        for &l in &pre {
            wb(l as u32, 4);
        }
        let wpre = |w: &mut dyn FnMut(u32, usize), sym: usize| {
            let code = match sym {
                0 => 0,
                3 => 1,
                4 => 2,
                5 => 3,
                8 => 4,
                9 => 5,
                16 => 6,
                19 => 7,
                _ => unreachable!(),
            };
            w(code, 3);
        };
        // Main (299): 0..248 -> 8 (via sym 16 3-bit repeats!), 248..257 -> 9 (via sym 16),
        // 257..271 -> 0 (14 via sym 19), 271..278 -> 9 (via sym 16), 278..299 -> 0 (21 via sym 19)
        wpre(&mut wb, 8);
        for _ in 0..24 {
            wpre(&mut wb, 16);
            wb(7, 3); // 7 + 3 = 10 repeats
        }
        wpre(&mut wb, 16);
        wb(4, 3); // 4 + 3 = 7 repeats (total 1 + 240 + 7 = 248)
        wpre(&mut wb, 9);
        wpre(&mut wb, 16);
        wb(5, 3); // 5 + 3 = 8 repeats (total 9: 248..257)
        wpre(&mut wb, 19);
        wb(14 - 11, 7);
        wpre(&mut wb, 9);
        wpre(&mut wb, 16);
        wb(3, 3); // 3 + 3 = 6 repeats (total 7: 271..278)
        wpre(&mut wb, 19);
        wb(21 - 11, 7);

        // Dist (60): 0..16 -> 4 (1 + 10 + 5), 16..60 -> 0 (44 via sym 19)
        wpre(&mut wb, 4);
        wpre(&mut wb, 16);
        wb(7, 3);
        wpre(&mut wb, 16);
        wb(2, 3);
        wpre(&mut wb, 19);
        wb(44 - 11, 7);

        // Low-dist (17): 0..15 -> 4 (1 + 10 + 4), 15..17 -> 5 (so ld=16 has 5-bit code 11111)
        wpre(&mut wb, 4);
        wpre(&mut wb, 16);
        wb(7, 3);
        wpre(&mut wb, 16);
        wb(1, 3);
        wpre(&mut wb, 5);
        wpre(&mut wb, 5);

        // Rep-len (28): 0..8 -> 3 (1 + 7), 8..28 -> 0 (20 via sym 19)
        wpre(&mut wb, 3);
        wpre(&mut wb, 16);
        wb(4, 3);
        wpre(&mut wb, 19);
        wb(20 - 11, 7);

        // Block 1 payload: 48 distinct literals 0x20..0x50
        let mut expected = Vec::new();
        for b in 0x20u8..0x50u8 {
            wb(b as u32, 8);
            expected.push(b);
        }
        // Match sym 274 (code 0x1FC, 9 bits -> len = 6), dist_slot = 10 (code 10, 4 bits -> base 32+1=33),
        // low_dist = 7 (code 0111, 4 bits) -> dist = 40; sets prev_low_dist = 7!
        wb(0x1FC, 9);
        wb(10, 4);
        wb(7, 4);
        for _ in 0..6 {
            let b = expected[expected.len() - 40];
            expected.push(b);
        }
        // End of Block 1 with table reload: sym 256 (code 0x1F8, 9 bits), bit0 = 1
        wb(0x1F8, 9);
        wb(1, 1);
        drop(wb);
        flush_align(&mut out, &mut cur, &mut bits_in);

        // Block 2: is_ppmd = 0, keep_old = 1 (preserve all 404 table entries via 404 delta-0s)
        let mut wb2 = |val: u32, n: usize| {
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
        wb2(0, 1);
        wb2(1, 1);
        // Pre-table: sym 0 -> len 1 (code 0), sym 1 -> len 1 (code 1)
        let mut pre2 = [0u8; 20];
        pre2[0] = 1;
        pre2[1] = 1;
        for &l in &pre2 {
            wb2(l as u32, 4);
        }
        for _ in 0..404 {
            wb2(0, 1);
        }
        // Immediately emit match sym 274 (len 6), dist_slot = 10 (base 33), low_dist = 16 (code 11111, 5 bits).
        // Because `read_tables29` MUST reset `prev_low_dist = 0`, dist == 33 (NOT 40!).
        wb2(0x1FC, 9);
        wb2(10, 4);
        wb2(0b11111, 5);
        for _ in 0..6 {
            let b = expected[expected.len() - 33];
            expected.push(b);
        }
        // Emit one more match using the active `low_dist_rep_count` (still 0 -> dist = 33, len = 6)
        wb2(0x1FC, 9);
        wb2(10, 4);
        for _ in 0..6 {
            let b = expected[expected.len() - 33];
            expected.push(b);
        }
        // End of file: sym 256 (0x1F8), bit0 = 0, bit1 = 1
        wb2(0x1F8, 9);
        wb2(0, 1);
        wb2(1, 1);
        drop(wb2);
        flush_align(&mut out, &mut cur, &mut bits_in);

        (out, expected)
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
