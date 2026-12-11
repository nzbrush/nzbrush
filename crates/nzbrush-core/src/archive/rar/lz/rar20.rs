//! RAR 2.0 / 2.6 (`UnpVer == 20` or `26`) streaming LZ77 + Canonical Huffman decoder.

use super::super::bitstream::{BitSource, StreamingBitReader};
use super::huffman::{CanonHuff, LBITS, LDECODE, SDBITS, SDDECODE};
use super::window::SlidingWindow;
use crate::error::{NzbError, Result};
use std::io::{Cursor, Read, Write};

const RAR20_WINDOW_SIZE: usize = 1 << 20; // 1 MiB max RAR 2.0 dictionary

const DDECODE20: [usize; 48] = [
    0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536,
    2048, 3072, 4096, 6144, 8192, 12288, 16384, 24576, 32768, 49152, 65536, 98304, 131072, 196608,
    262144, 327680, 393216, 458752, 524288, 589824, 655360, 720896, 786432, 851968, 917504, 983040,
];
const DBITS20: [usize; 48] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13, 14, 14, 15, 15, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
];

/// Stateful streaming RAR 2.0 / RAR 2.6 (`UnpVer == 20` or `26`) LZ77 + Canonical Huffman decoder
/// with a fixed 1 MiB circular sliding window and spec-accurate circular `old_dist` ring buffer.
pub struct Rar20Decoder {
    window: SlidingWindow,
    old_table: [u8; 374],
    main_tbl: CanonHuff,
    dist_tbl: CanonHuff,
    rep_tbl: CanonHuff,
    pub(super) tables_ready: bool,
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
