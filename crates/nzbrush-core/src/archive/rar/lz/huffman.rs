//! Canonical Huffman table and shared length/short-distance tables for RAR 2.0 / 2.9 / 5.0.

use super::super::bitstream::BitSource;
use crate::error::{NzbError, Result};

const FAST_HUFF_BITS: usize = 10;
const FAST_HUFF_SIZE: usize = 1 << FAST_HUFF_BITS;
const MAX_HUFF_SYMBOLS: usize = 320;

// Standard RAR 2.9 / 2.0 length & distance tables
pub(super) const LDECODE: [usize; 28] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128,
    160, 192, 224,
];
pub(super) const LBITS: [usize; 28] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5,
];
pub(super) const SDDECODE: [usize; 8] = [0, 4, 8, 16, 32, 64, 128, 192];
pub(super) const SDBITS: [usize; 8] = [2, 2, 3, 4, 5, 6, 6, 6];

/// Fast flat canonical Huffman table supporting up to 15-bit codes with a 10-bit (2 KiB L1-resident)
/// single-lookup prefix table and zero-loop 15-bit peek resolution for 11..=15-bit codes.
#[derive(Clone)]
pub(crate) struct CanonHuff {
    max_len: usize,
    count: [u32; 16],
    pub(super) first_code: [u32; 16],
    pub(super) first_sym: [usize; 16],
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
    pub(super) fn fast_peek(&self, bit_buf: u64) -> u16 {
        self.fast[(bit_buf >> (64 - FAST_HUFF_BITS)) as usize]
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
                        return Err(br.underflow_error());
                    }
                    br.consume_unchecked(len);
                    return Ok(self.symbols[self.first_sym[len] + (c - fc) as usize]);
                }
            }
        }
        if check_eof && br.is_streaming_incomplete() && (br.bit_cnt() as usize) < self.max_len {
            return Err(br.underflow_error());
        }
        Err(NzbError::Archive(
            "Invalid canonical Huffman code in RAR stream".into(),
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
                return Err(br.underflow_error());
            }
            br.consume_unchecked(bits);
            return Ok(entry >> 4);
        }
        self.decode_long(br, (buf >> 49) as u32, true)
    }
}
