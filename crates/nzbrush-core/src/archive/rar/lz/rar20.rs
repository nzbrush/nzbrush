//! RAR 2.0 / 2.6 (`UnpVer == 20` or `26`) streaming LZ77 + Audio + Canonical Huffman decoder.

use super::super::bitstream::{BitSource, ChunkedBitReader, StreamingBitReader};
use super::huffman::{CanonHuff, LBITS, LDECODE, SDBITS, SDDECODE};
use super::window::{SlidingWindow, WINDOW_FLUSH_THRESHOLD};
use crate::error::{NzbError, Result};
use std::io::{Cursor, Read, Write};

const RAR20_WINDOW_SIZE: usize = 1 << 20; // 1 MiB max RAR 2.0 dictionary
const MC20: usize = 257;
const MAX_TABLE20_SIZE: usize = MC20 * 4; // 1028 (max 4 audio channels * 257 symbols)

#[derive(Clone, Copy, Default)]
struct AudioVariables {
    k1: i32,
    k2: i32,
    k3: i32,
    k4: i32,
    k5: i32,
    d1: i32,
    d2: i32,
    d3: i32,
    d4: i32,
    last_delta: i32,
    dif: [u32; 11],
    byte_count: u32,
    last_char: i32,
}

const DDECODE20: [usize; 48] = [
    0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536,
    2048, 3072, 4096, 6144, 8192, 12288, 16384, 24576, 32768, 49152, 65536, 98304, 131072, 196608,
    262144, 327680, 393216, 458752, 524288, 589824, 655360, 720896, 786432, 851968, 917504, 983040,
];
const DBITS20: [usize; 48] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13, 14, 14, 15, 15, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
];

/// Stateful streaming RAR 2.0 / RAR 2.6 (`UnpVer == 20` or `26`) LZ77 + Audio + Canonical Huffman
/// decoder with a fixed 1 MiB circular sliding window and spec-accurate circular `old_dist` ring buffer.
pub struct Rar20Decoder {
    window: SlidingWindow,
    old_table: [u8; MAX_TABLE20_SIZE],
    main_tbl: CanonHuff,
    dist_tbl: CanonHuff,
    rep_tbl: CanonHuff,
    aud_tbl: [CanonHuff; 4],
    pub(super) tables_ready: bool,
    old_dist: [usize; 4],
    old_dist_ptr: usize,
    last_dist: usize,
    last_length: usize,
    audio_block: bool,
    channels: usize,
    cur_channel: usize,
    channel_delta: i32,
    aud_vars: [AudioVariables; 4],
}

impl Default for Rar20Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Rar20Decoder {
    pub(super) fn prepare_chunk(&mut self, br: &mut ChunkedBitReader) -> Result<bool> {
        self.window.ensure_allocated();
        if !self.tables_ready {
            let mark = br.checkpoint();
            if let Err(e) = self.read_tables20(br) {
                if br.needs_more_input() {
                    br.restore(mark);
                    return Ok(false);
                }
                return Err(e);
            }
        }

        Ok(true)
    }
    pub(super) fn flush_pending<W: Write>(&mut self, out: &mut W) -> Result<()> {
        if self.window.pending_bytes() > 0 {
            self.window.flush_to(out)?;
        }
        Ok(())
    }

    pub fn new() -> Self {
        Self {
            window: SlidingWindow::new(RAR20_WINDOW_SIZE),
            old_table: [0u8; MAX_TABLE20_SIZE],
            main_tbl: CanonHuff::default(),
            dist_tbl: CanonHuff::default(),
            rep_tbl: CanonHuff::default(),
            aud_tbl: std::array::from_fn(|_| CanonHuff::default()),
            tables_ready: false,
            old_dist: [0; 4],
            old_dist_ptr: 0,
            last_dist: 0,
            last_length: 0,
            audio_block: false,
            channels: 1,
            cur_channel: 0,
            channel_delta: 0,
            aud_vars: [AudioVariables::default(); 4],
        }
    }

    pub(super) fn prepare_file(&mut self, solid: bool) {
        self.window.ensure_allocated();
        if !solid {
            self.window.reset();
            self.old_table = [0u8; MAX_TABLE20_SIZE];
            self.tables_ready = false;
            self.old_dist = [0; 4];
            self.old_dist_ptr = 0;
            self.last_dist = 0;
            self.last_length = 0;
            self.audio_block = false;
            self.channels = 1;
            self.cur_channel = 0;
            self.channel_delta = 0;
            self.aud_vars = [AudioVariables::default(); 4];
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

    /// Execute one atomic suspendable RAR 2.0 LZ or Audio step over `ChunkedBitReader`.
    /// Never mutates decoder state until all bits required by the step have been read.
    pub(super) fn decode_rar20_streaming_step<W: Write>(
        &mut self,
        br: &mut ChunkedBitReader,
        unpacked_size: u64,
        produced: &mut u64,
        out: &mut W,
    ) -> Result<()> {
        if self.audio_block {
            return self.decode_audio_step(br, produced, out);
        }
        let sym = self.main_tbl.decode(br)? as usize;
        if sym < 256 {
            let rem = unpacked_size - *produced;
            if self.window.pending_bytes() < WINDOW_FLUSH_THRESHOLD {
                let written = self.window.push_literal_and_fast_run(
                    sym as u8,
                    rem,
                    WINDOW_FLUSH_THRESHOLD,
                    &self.main_tbl,
                    br,
                );
                *produced += written as u64;
                if self.window.pending_bytes() >= WINDOW_FLUSH_THRESHOLD {
                    self.window.flush_to(out)?;
                }
            } else {
                self.window.push_byte(sym as u8, out)?;
                *produced += 1;
            }
            return Ok(());
        }
        self.decode_non_literal_rar20_sym(sym, br, unpacked_size, produced, out)
    }

    #[inline]
    fn decode_audio_step<B: BitSource, W: Write>(
        &mut self,
        br: &mut B,
        produced: &mut u64,
        out: &mut W,
    ) -> Result<()> {
        let sym = self.aud_tbl[self.cur_channel].decode(br)? as usize;
        if sym == 256 {
            self.read_tables20(br)?;
        } else {
            let b = self.decode_audio_sample(sym as i32);
            self.cur_channel += 1;
            if self.cur_channel >= self.channels {
                self.cur_channel = 0;
            }
            self.window.push_byte(b, out)?;
            *produced += 1;
        }
        Ok(())
    }

    #[inline]
    fn decode_non_literal_rar20_sym<B: BitSource, W: Write>(
        &mut self,
        sym: usize,
        br: &mut B,
        unpacked_size: u64,
        produced: &mut u64,
        out: &mut W,
    ) -> Result<()> {
        if sym == 269 {
            self.read_tables20(br)?;
        } else if sym == 256 {
            // Repeat last match; RAR 2.0 CopyString20 records (last_dist, last_length)
            // into the circular old_dist ring buffer on every copy, including sym 256.
            if self.last_length > 0 {
                let dist = self.last_dist;
                let length = self.last_length;
                *produced += self.copy_string20(dist, length, unpacked_size - *produced, out)?;
            }
        } else if (257..261).contains(&sym) {
            // Circular ring-buffer lookup: (old_dist_ptr - (sym - 256)) & 3
            let dist = self.old_dist[self.old_dist_ptr.wrapping_sub(sym - 256) & 3];
            let len_slot = self.rep_tbl.decode(br)? as usize;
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
            *produced += self.copy_string20(dist, length, unpacked_size - *produced, out)?;
        } else if (261..269).contains(&sym) {
            let sd_idx = sym - 261;
            let mut dist = SDDECODE[sd_idx] + 1;
            if SDBITS[sd_idx] > 0 {
                dist += br.read_bits(SDBITS[sd_idx])? as usize;
            }
            *produced += self.copy_string20(dist, 2, unpacked_size - *produced, out)?;
        } else if (270..298).contains(&sym) {
            let len_slot = sym - 270;
            let mut length = LDECODE[len_slot] + 3;
            if LBITS[len_slot] > 0 {
                length += br.read_bits(LBITS[len_slot])? as usize;
            }
            let dist_slot = self.dist_tbl.decode(br)? as usize;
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
            *produced += self.copy_string20(dist, length, unpacked_size - *produced, out)?;
        } else {
            return Err(NzbError::Archive(format!("Invalid RAR 2.0 symbol {sym}")));
        }
        Ok(())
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
        self.prepare_file(solid);
        if unpacked_size == 0 {
            return Ok(0);
        }

        let mut br = StreamingBitReader::new(reader);
        let mut produced = 0u64;

        // RAR 2.0 `Unpack20(solid)`: non-solid files always read fresh Huffman tables;
        // solid files continue using the previous file's tables until symbol 269/256 reloads them
        // (with a `!self.tables_ready` guard in case the first file has the solid flag set).
        if !solid || !self.tables_ready {
            self.read_tables20(&mut br)?;
        }

        while produced < unpacked_size {
            if self.audio_block {
                self.decode_audio_step(&mut br, &mut produced, out)?;
                continue;
            }
            let sym = self.main_tbl.decode(&mut br)? as usize;
            if sym < 256 {
                self.window.push_byte(sym as u8, out)?;
                produced += 1;
            } else {
                self.decode_non_literal_rar20_sym(sym, &mut br, unpacked_size, &mut produced, out)?;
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

    /// Spec-accurate RAR 2.0 `Unpack::DecodeAudio` 5-weight adaptive delta predictor.
    fn decode_audio_sample(&mut self, delta: i32) -> u8 {
        let v = &mut self.aud_vars[self.cur_channel];
        v.byte_count = v.byte_count.wrapping_add(1);
        v.d4 = v.d3;
        v.d3 = v.d2;
        v.d2 = v.last_delta.wrapping_sub(v.d1);
        v.d1 = v.last_delta;

        let pch = 8i32
            .wrapping_mul(v.last_char)
            .wrapping_add(v.k1.wrapping_mul(v.d1))
            .wrapping_add(v.k2.wrapping_mul(v.d2))
            .wrapping_add(v.k3.wrapping_mul(v.d3))
            .wrapping_add(v.k4.wrapping_mul(v.d4))
            .wrapping_add(v.k5.wrapping_mul(self.channel_delta));
        let predicted = ((pch >> 3) & 0xFF) as u32;
        let ch = predicted.wrapping_sub(delta as u32) & 0xFF;

        let d = ((delta as u8 as i8) as i32) << 3;
        v.dif[0] = v.dif[0].wrapping_add(d.unsigned_abs());
        v.dif[1] = v.dif[1].wrapping_add(d.wrapping_sub(v.d1).unsigned_abs());
        v.dif[2] = v.dif[2].wrapping_add(d.wrapping_add(v.d1).unsigned_abs());
        v.dif[3] = v.dif[3].wrapping_add(d.wrapping_sub(v.d2).unsigned_abs());
        v.dif[4] = v.dif[4].wrapping_add(d.wrapping_add(v.d2).unsigned_abs());
        v.dif[5] = v.dif[5].wrapping_add(d.wrapping_sub(v.d3).unsigned_abs());
        v.dif[6] = v.dif[6].wrapping_add(d.wrapping_add(v.d3).unsigned_abs());
        v.dif[7] = v.dif[7].wrapping_add(d.wrapping_sub(v.d4).unsigned_abs());
        v.dif[8] = v.dif[8].wrapping_add(d.wrapping_add(v.d4).unsigned_abs());
        v.dif[9] = v.dif[9].wrapping_add(d.wrapping_sub(self.channel_delta).unsigned_abs());
        v.dif[10] = v.dif[10].wrapping_add(d.wrapping_add(self.channel_delta).unsigned_abs());

        let new_delta = ((ch as i32).wrapping_sub(v.last_char) as u8 as i8) as i32;
        v.last_delta = new_delta;
        self.channel_delta = new_delta;
        v.last_char = ch as i32;

        if (v.byte_count & 0x1F) == 0 {
            let mut min_dif = v.dif[0];
            let mut num_min_dif = 0usize;
            v.dif[0] = 0;
            for (i, slot) in v.dif.iter_mut().enumerate().skip(1) {
                if *slot < min_dif {
                    min_dif = *slot;
                    num_min_dif = i;
                }
                *slot = 0;
            }
            match num_min_dif {
                1 if v.k1 >= -16 => v.k1 -= 1,
                2 if v.k1 < 16 => v.k1 += 1,
                3 if v.k2 >= -16 => v.k2 -= 1,
                4 if v.k2 < 16 => v.k2 += 1,
                5 if v.k3 >= -16 => v.k3 -= 1,
                6 if v.k3 < 16 => v.k3 += 1,
                7 if v.k4 >= -16 => v.k4 -= 1,
                8 if v.k4 < 16 => v.k4 += 1,
                9 if v.k5 >= -16 => v.k5 -= 1,
                10 if v.k5 < 16 => v.k5 += 1,
                _ => {}
            }
        }
        ch as u8
    }

    /// Decode a RAR 2.0 table block (LZ77 or 1..=4-channel Audio) without mutating `self` until
    /// all bits have been read and validated.
    pub(super) fn read_tables20<B: BitSource>(&mut self, br: &mut B) -> Result<()> {
        const NC20: usize = 298;
        const DC20: usize = 48;
        const RC20: usize = 28;
        const BC20: usize = 19;
        const LZ_TOTAL20: usize = NC20 + DC20 + RC20; // 374

        // Note: RAR 2.0 ReadTables20 does NOT byte-align mid-stream (at start of file bit_pos is 0).
        let is_audio = br.read_bits(1)? != 0;
        let keep_old = br.read_bits(1)? != 0;
        let (channels, table_size) = if is_audio {
            let ch = (br.read_bits(2)? as usize) + 1;
            (ch, MC20 * ch)
        } else {
            (self.channels, LZ_TOTAL20)
        };
        let mut base_old = if keep_old {
            self.old_table
        } else {
            [0u8; MAX_TABLE20_SIZE]
        };

        let mut bit_lengths = [0u8; BC20];
        for b in &mut bit_lengths {
            *b = br.read_bits(4)? as u8;
        }
        let pre = CanonHuff::from_lengths(&bit_lengths)?;
        let mut table = [0u8; MAX_TABLE20_SIZE];
        let mut idx = 0usize;
        while idx < table_size {
            let sym = pre.decode(br)? as usize;
            if sym < 16 {
                table[idx] = (base_old[idx] + sym as u8) & 15;
                idx += 1;
            } else if sym == 16 {
                let rep = br.read_bits(2)? as usize + 3;
                if idx == 0 {
                    return Err(NzbError::Archive("Invalid RAR 2.0 repeat at 0".into()));
                }
                let prev = table[idx - 1];
                for _ in 0..rep.min(table_size - idx) {
                    table[idx] = prev;
                    idx += 1;
                }
            } else {
                let rep = if sym == 17 {
                    br.read_bits(3)? as usize + 3
                } else {
                    br.read_bits(7)? as usize + 11
                };
                for _ in 0..rep.min(table_size - idx) {
                    table[idx] = 0;
                    idx += 1;
                }
            }
        }

        if is_audio {
            let mut new_aud: [Option<CanonHuff>; 4] = [None, None, None, None];
            for (ch, slot) in new_aud.iter_mut().enumerate().take(channels) {
                *slot = Some(CanonHuff::from_lengths(&table[ch * MC20..(ch + 1) * MC20])?);
            }
            base_old[..table_size].copy_from_slice(&table[..table_size]);
            self.old_table = base_old;
            self.audio_block = true;
            self.channels = channels;
            if self.cur_channel >= channels {
                self.cur_channel = 0;
            }
            for (dst, src) in self.aud_tbl.iter_mut().zip(new_aud).take(channels) {
                if let Some(tbl) = src {
                    *dst = tbl;
                }
            }
        } else {
            let main_tbl = CanonHuff::from_lengths(&table[0..NC20])?;
            let dist_tbl = CanonHuff::from_lengths(&table[NC20..NC20 + DC20])?;
            let rep_tbl = CanonHuff::from_lengths(&table[NC20 + DC20..LZ_TOTAL20])?;
            base_old[..table_size].copy_from_slice(&table[..table_size]);
            self.old_table = base_old;
            self.audio_block = false;
            self.main_tbl = main_tbl;
            self.dist_tbl = dist_tbl;
            self.rep_tbl = rep_tbl;
        }
        self.tables_ready = true;
        Ok(())
    }
}

/// Pure-Rust RAR 2.0 (`UnpVer == 20`) LZ77 + Canonical Huffman one-shot decoder.
pub fn decompress_rar20_stream(compressed: &[u8], unpacked_size: usize) -> Result<Vec<u8>> {
    let mut dec = Rar20Decoder::new();
    dec.decode_file(compressed, unpacked_size, false)
}
