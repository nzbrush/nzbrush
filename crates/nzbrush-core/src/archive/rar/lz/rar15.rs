//! Legacy RAR 1.5 adaptive Huffman/LZ decoding (file header version 15).
//! Format reference: bitplane/rar-research, doc/RAR13_FORMAT_SPECIFICATION.md
//! section 6. This bitstream also occurs in archives with the modern RAR marker.
use super::super::bitstream::{BitSource, StreamingBitReader};
use crate::error::{NzbError, Result};
use std::io::{Read, Write};

/// Counts of consecutive codewords per width. The final width covers
/// the rest of the prefix space, including the literal escape at rank 256.
struct Book(usize, &'static [usize]);
const LENGTH: Book = Book(2, &[2, 1, 2, 2, 4, 5, 4, 4, 8, 0]);
const WIDE: Book = Book(3, &[5, 2, 2, 4, 5, 4, 4, 8, 2]);
const SYMBOLS: [Book; 5] = [
    Book(4, &[8, 8, 8, 9, 0, 0, 0, 0]),
    Book(5, &[4, 40, 16, 16, 4, 0, 47]),
    Book(5, &[2, 5, 46, 64, 116]),
    Book(6, &[2, 14, 202, 33]),
    Book(8, &[255]),
];

fn peek(src: &mut impl BitSource) -> Result<usize> {
    if src.bit_cnt() < 16 {
        src.refill()?;
    }
    Ok((src.bit_buf() >> 48) as usize)
}

impl Book {
    fn read(&self, src: &mut impl BitSource) -> Result<usize> {
        let mut value = peek(src)?;
        let mut width = self.0;
        let mut base = 0;
        for &count in self.1 {
            let span = count << (16 - width);
            if value < span {
                break;
            }
            value -= span;
            base += count;
            width += 1;
        }
        src.read_bits(width)?;
        Ok(base + (value >> (16 - width)))
    }
}

struct Ranking {
    symbols: [u8; 256],
    freq: [u8; 256],
    front: [u8; 256],
}

impl Ranking {
    fn flags() -> Self {
        Self {
            symbols: std::array::from_fn(|i| (i as u8).wrapping_neg()),
            ..Self::new()
        }
    }
    fn new() -> Self {
        Self {
            symbols: std::array::from_fn(|i| i as u8),
            freq: [0; 256],
            front: [0; 256],
        }
    }
    fn rescale(&mut self) {
        self.freq = std::array::from_fn(|i| 7 - (i / 32) as u8);
        self.front.fill(0);
        for (i, front) in self.front.iter_mut().take(7).enumerate() {
            *front = (7 - i) as u8 * 32;
        }
    }
    fn promote(&mut self, rank: usize, limit: u8) -> u8 {
        let i = rank & 255;
        let symbol = self.symbols[i];
        if self.freq[i] >= limit {
            self.rescale();
        }
        let next = &mut self.front[self.freq[i] as usize];
        let dest = *next as usize;
        *next = next.wrapping_add(1);
        self.freq[i] += 1;
        self.freq.swap(i, dest);
        self.symbols.swap(i, dest);
        symbol
    }
}

fn smooth(avg: &mut usize, sample: usize, shift: u32) {
    *avg += sample;
    *avg -= *avg >> shift;
}

struct Model {
    literal: Ranking,
    flags: Ranking,
    high: Ranking,
    near: [u8; 256],
    bias: [usize; 2],
    literal_avg: usize,
    high_avg: usize,
    long_avg: usize,
    short_avg: usize,
    near_hits: usize,
    threshold: usize,
    alternate: bool,
    recent: [usize; 4],
    previous: (usize, usize),
    literals: usize,
}

impl Default for Model {
    fn default() -> Self {
        let mut high = Ranking::new();
        high.rescale();
        Self {
            literal: Ranking::new(),
            flags: Ranking::flags(),
            high,
            near: std::array::from_fn(|i| i as u8),
            bias: [128; 2],
            literal_avg: 0x3500,
            high_avg: 0,
            long_avg: 0,
            short_avg: 0,
            near_hits: 0,
            threshold: 0x2001,
            alternate: false,
            recent: [0; 4],
            previous: (0, 0),
            literals: 0,
        }
    }
}

#[derive(Default)]
struct Mode {
    bits: u8,
    left: u8,
    static_run: bool,
    repeats: u8,
}

enum Token {
    Byte(u8),
    Copy(usize, usize),
    Switch,
}

impl Model {
    fn flag(&mut self, src: &mut impl BitSource, m: &mut Mode) -> Result<bool> {
        if m.left == 0 {
            let rank = SYMBOLS[2].read(src)?;
            if rank > 255 {
                return Err(NzbError::Archive("Invalid RAR 1.5 flag rank".into()));
            }
            m.bits = self.flags.promote(rank, 255);
            m.left = 8;
        }
        m.left -= 1;
        Ok(m.bits & (1 << m.left) != 0)
    }

    fn remember(&mut self, d: usize, n: usize) -> Token {
        self.recent.rotate_right(1);
        self.recent[0] = d;
        self.previous = (d, n);
        Token::Copy(d, n)
    }

    fn next(&mut self, src: &mut impl BitSource, m: &mut Mode) -> Result<Token> {
        if m.static_run {
            return self.literal_token(src, m);
        }
        let preferred = self.flag(src, m)?;
        if !preferred && !self.flag(src, m)? {
            self.literals = 0;
            return self.short(src, m);
        }
        let is_long = preferred == (self.bias[1] > self.bias[0]);
        if is_long {
            self.literals = 0;
            self.long(src)
        } else {
            self.literal_token(src, m)
        }
    }

    fn boost(&mut self, slot: usize) {
        self.bias[slot] += 16;
        if self.bias[slot] > 255 {
            self.bias[slot] = 144;
            self.bias[1 - slot] /= 2;
        }
    }

    fn literal_token(&mut self, src: &mut impl BitSource, m: &mut Mode) -> Result<Token> {
        let book = [0xe00, 0x3600, 0x5e00, 0x7600].partition_point(|&v| v <= self.literal_avg);
        let mut rank = SYMBOLS[book].read(src)?;
        if m.static_run {
            if rank == 0 {
                if src.read_bits(1)? != 0 {
                    self.literals = 0;
                    m.static_run = false;
                    return Ok(Token::Switch);
                }
                let n = 3 + src.read_bits(1)? as usize;
                let d = SYMBOLS[2].read(src)? * 32 + src.read_bits(5)? as usize;
                return Ok(Token::Copy(d, n));
            }
            rank -= 1;
        } else {
            self.literals = (self.literals + 1).min(17);
            m.static_run = self.literals > 16 && m.left == 0;
        }
        smooth(&mut self.literal_avg, rank & 255, 8);
        self.boost(0);
        Ok(Token::Byte(self.literal.promote(rank, 161)))
    }

    fn short(&mut self, src: &mut impl BitSource, m: &mut Mode) -> Result<Token> {
        let (last_d, last_n) = self.previous;
        if m.repeats == 2 {
            if src.read_bits(1)? != 0 {
                return Ok(Token::Copy(last_d, last_n));
            }
            m.repeats = 0;
        }
        let b = peek(src)? >> 8;
        // Prefixes 80..9f, b0..bf and c0..cf have fixed control meanings.
        let (code, width) = match b {
            0x80..=0x8f => (10, 4),
            0x90..=0x97 => (11, 5),
            0x98..=0x9b => (12, 6),
            0x9c..=0x9f => (13, 6),
            0xb0..=0xbf if self.alternate => (14, 4),
            0xc0..=0xcf => (9, 4),
            _ if self.short_avg < 37 => match b {
                0..=127 => (0, 1),
                160..=191 => (1, 3 + usize::from(self.alternate)),
                208..=223 => (2, 4),
                224..=239 => (3, 4),
                240..=247 => (4, 5),
                248..=251 => (5, 6),
                252..=253 => (6, 7),
                254 => (7, 8),
                _ => (8, 8),
            },
            _ => match b {
                0..=63 => (0, 2),
                64..=95 => (1, 3),
                96..=127 => (2, 3),
                160..=191 => (3, 3 + usize::from(self.alternate)),
                208..=223 => (4, 4),
                224..=239 => (5, 4),
                240..=247 => (6, 5),
                248..=251 => (7, 6),
                _ => (8, 6),
            },
        };
        src.read_bits(width)?;
        if code == 9 {
            m.repeats += 1;
            return Ok(Token::Copy(last_d, last_n));
        }
        m.repeats = 0;
        if code == 14 {
            let n = WIDE.read(src)? + 5;
            let d = 0x8000 + src.read_bits(15)? as usize;
            self.previous = (d, n);
            return Ok(Token::Copy(d, n));
        }
        if code >= 10 {
            let n = LENGTH.read(src)? + 2;
            if n == 257 && code == 10 {
                self.alternate = !self.alternate;
                return Ok(Token::Switch);
            }
            let d = self.recent[code - 10];
            return Ok(self.remember(
                d,
                n + usize::from(d > 256) + usize::from(d >= self.threshold),
            ));
        }
        smooth(&mut self.short_avg, code, 4);
        let i = SYMBOLS[2].read(src)? & 255;
        let d = self.near[i] as usize + 1;
        self.near.swap(i, i.saturating_sub(1));
        Ok(self.remember(d, code + 2))
    }

    fn long(&mut self, src: &mut impl BitSource) -> Result<Token> {
        self.boost(1);
        let before = self.long_avg;
        let n = match before {
            122.. => WIDE.read(src)?,
            64.. => LENGTH.read(src)?,
            _ if peek(src)? < 256 => src.read_bits(16)? as usize,
            _ => {
                let count = (peek(src)? as u16).leading_zeros() as usize;
                src.read_bits(count + 1)?;
                count
            }
        };
        smooth(&mut self.long_avg, n, 5);
        let book = [0x700, 0x2900].partition_point(|&v| v <= self.high_avg);
        let rank = SYMBOLS[book].read(src)?;
        smooth(&mut self.high_avg, rank, 8);
        let d = self.high.promote(rank, 255) as usize * 128 + src.read_bits(7)? as usize;
        let hits = self.near_hits;
        if n != 1 && n != 4 {
            if n == 0 && d <= self.threshold {
                smooth(&mut self.near_hits, 1, 8);
            } else {
                self.near_hits = self.near_hits.saturating_sub(1);
            }
        }
        let length = n + 3 + usize::from(d >= self.threshold) + 8 * usize::from(d <= 256);
        self.threshold = if hits > 176 || (self.literal_avg >= 0x2a00 && before < 64) {
            0x7f00
        } else {
            0x2001
        };
        Ok(self.remember(d, length))
    }
}

/// Reuse the last 64 KiB across solid members, flushing each completed window.
#[derive(Default)]
pub(crate) struct Decoder {
    model: Model,
    window: Vec<u8>,
    pos: usize,
    failed: bool,
}
impl Decoder {
    pub(crate) fn decode<R: Read, W: Write>(
        &mut self,
        reader: R,
        size: u64,
        solid: bool,
        out: &mut W,
    ) -> Result<u64> {
        if !solid {
            self.model = Model::default();
            self.pos = 0;
            self.failed = false;
        } else if self.failed {
            return Err(NzbError::Archive("Incomplete RAR 1.5 solid history".into()));
        }
        self.failed = true;
        let mut src = StreamingBitReader::new(reader);
        let mut mode = Mode::default();
        self.window.resize(65536, 0);
        let mut start = self.pos & 65535;
        let mut remaining = size;
        while remaining != 0 {
            let (distance, n, literal) = match self.model.next(&mut src, &mut mode)? {
                Token::Switch => continue,
                Token::Byte(b) => (0, 1, Some(b)),
                Token::Copy(d, n) => {
                    if n == 0 || n as u64 > remaining {
                        return Err(NzbError::Archive("Invalid RAR 1.5 match length".into()));
                    }
                    (d, n, None)
                }
            };
            let valid = distance > 0 && distance <= self.pos;
            for _ in 0..n {
                self.window[self.pos & 65535] = match literal {
                    Some(byte) => byte,
                    None if valid => self.window[(self.pos - distance) & 65535],
                    None => 0, // references into the initial zero-filled dictionary
                };
                self.pos += 1;
                // Retain one full window of addressable history even on 32-bit hosts.
                if self.pos == 131072 {
                    self.pos = 65536;
                }
                if self.pos & 65535 == 0 {
                    out.write_all(&self.window[start..])?;
                    start = 0;
                }
            }
            remaining -= n as u64;
        }
        out.write_all(&self.window[start..self.pos & 65535])?;
        self.failed = false;
        Ok(size)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // Flag byte 0x80, literal A, then a two-byte match at distance one.
    const AAA: &[u8] = &[0xc5, 0xf2, 0x80];
    #[test]
    fn legacy_solid_copy_and_failure_reset() {
        let mut dec = Decoder::default();
        let mut out = Vec::new();
        dec.decode(AAA, 3, false, &mut out).unwrap();
        // After promotion, flag rank one points to zero. Short match with no literals.
        dec.decode(&[8, 0][..], 2, true, &mut out).unwrap();
        assert_eq!(out, b"AAAAA");
        assert!(dec.decode(AAA, 2, false, &mut out).is_err());
        assert!(dec.decode(&[8, 0][..], 2, true, &mut out).is_err());
        assert!(dec.decode(&AAA[..1], 3, false, &mut out).is_err());
        dec.decode(AAA, 3, false, &mut out).unwrap();
        assert_eq!(out, b"AAAAAAAA");
    }

    #[test]
    fn legacy_literal_run_switches_after_sixteen_at_next_flag_boundary() {
        // Three groups of eight literals. The third still has a flag word.
        let mut bits = String::new();
        for i in 0..26 {
            if i == 0 {
                bits.push_str("00001");
            } else if i == 8 || i == 16 {
                bits.push_str("00000");
            }
            let rank = i + usize::from(i >= 24);
            if rank < 4 {
                bits.push_str(&format!("{rank:05b}"));
            } else {
                bits.push_str(&format!("{:06b}", rank + 4));
            }
        }
        bits.push_str("0000000");
        let packed: Vec<u8> = bits
            .as_bytes()
            .as_chunks::<8>()
            .0
            .iter()
            .map(|chunk| u8::from_str_radix(std::str::from_utf8(chunk).unwrap(), 2).unwrap())
            .collect();
        let mut out = Vec::new();
        Decoder::default()
            .decode(&packed[..], 26, false, &mut out)
            .unwrap();
        assert_eq!(out, (0..26).collect::<Vec<u8>>());
    }
}
