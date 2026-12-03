//! Pure-Rust RAR 2.9 / RAR 3.x / RAR 4.x (`UnpVer == 29`) and RAR 2.0 (`UnpVer == 20`)
//! LZ77 + Canonical Huffman decompressors, RAR4 `LHD_UNICODE` filename decoder, and RAR 2.9 encoder.

use crate::error::{NzbError, Result};
use std::collections::HashMap;

/// Bitstream reader (MSB-first, matching RAR 2.0 / RAR 2.9 / RAR 5.0 wire order).
pub(crate) struct MsbBitReader<'a> {
    data: &'a [u8],
    pub bit_pos: usize,
}

impl<'a> MsbBitReader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, bit_pos: 0 }
    }

    pub fn align_byte(&mut self) {
        let rem = self.bit_pos & 7;
        if rem != 0 {
            self.bit_pos += 8 - rem;
        }
    }

    pub fn read_bits(&mut self, n: usize) -> Result<u32> {
        if n == 0 {
            return Ok(0);
        }
        if n > 32 {
            return Err(NzbError::Archive("RAR bit read > 32".into()));
        }
        if self.bit_pos + n > self.data.len() * 8 {
            return Err(NzbError::Archive("Unexpected EOF in RAR bitstream".into()));
        }
        let mut val = 0u32;
        for _ in 0..n {
            let byte = self.data[self.bit_pos >> 3];
            let bit = (byte >> (7 - (self.bit_pos & 7))) & 1;
            val = (val << 1) | (bit as u32);
            self.bit_pos += 1;
        }
        Ok(val)
    }
}

/// Canonical Huffman table supporting up to 15-bit codes.
#[derive(Default, Clone)]
pub(crate) struct CanonHuff {
    max_len: usize,
    by_len: Vec<HashMap<u32, u16>>,
}

impl CanonHuff {
    pub fn from_lengths(lengths: &[u8]) -> Result<Self> {
        let max_len = lengths.iter().copied().max().unwrap_or(0) as usize;
        if max_len > 15 {
            return Err(NzbError::Archive("RAR Huffman code length > 15".into()));
        }
        let mut bl_count = [0u32; 16];
        for &l in lengths {
            if l > 0 {
                bl_count[l as usize] += 1;
            }
        }
        let mut next_code = [0u32; 16];
        let mut code = 0u32;
        for bits in 1..=max_len {
            code = (code + bl_count[bits - 1]) << 1;
            next_code[bits] = code;
        }
        let mut by_len = vec![HashMap::new(); max_len + 1];
        for (sym, &l) in lengths.iter().enumerate() {
            if l > 0 {
                let c = next_code[l as usize];
                next_code[l as usize] += 1;
                by_len[l as usize].insert(c, sym as u16);
            }
        }
        Ok(Self { max_len, by_len })
    }

    pub fn decode(&self, br: &mut MsbBitReader<'_>) -> Result<u16> {
        let mut code = 0u32;
        for len in 1..=self.max_len {
            code = (code << 1) | br.read_bits(1)?;
            if let Some(&sym) = self.by_len[len].get(&code) {
                return Ok(sym);
            }
        }
        Err(NzbError::Archive("Invalid canonical Huffman code in RAR4 stream".into()))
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

fn init_rar29_dist_tables() -> ([usize; 60], [usize; 60]) {
    let mut ddecode = [0usize; 60];
    let mut dbits = [0usize; 60];
    let mut dist = 0usize;
    let mut bit_len = 0usize;
    let mut slot = 0usize;
    let dist_counts = [4, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 14, 0, 12];
    for &cnt in &dist_counts {
        for _ in 0..cnt {
            if slot >= 60 {
                break;
            }
            ddecode[slot] = dist;
            dbits[slot] = bit_len;
            dist += 1usize << bit_len;
            slot += 1;
        }
        bit_len += 1;
    }
    (ddecode, dbits)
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

/// Stateful RAR 2.9 / RAR 3.x / RAR 4.x (`UnpVer == 29`) LZ77 + Canonical Huffman decoder
/// supporting solid archives across consecutive files.
pub struct Rar29Decoder {
    window: Vec<u8>,
    old_table: [u8; 404],
    main_tbl: CanonHuff,
    dist_tbl: CanonHuff,
    low_dist_tbl: CanonHuff,
    rep_len_tbl: CanonHuff,
    tables_ready: bool,
    old_dist: [usize; 4],
    old_dist_ptr: usize,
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
            window: Vec::new(),
            old_table: [0u8; 404],
            main_tbl: CanonHuff::default(),
            dist_tbl: CanonHuff::default(),
            low_dist_tbl: CanonHuff::default(),
            rep_len_tbl: CanonHuff::default(),
            tables_ready: false,
            old_dist: [0; 4],
            old_dist_ptr: 0,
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
        if !solid {
            self.window.clear();
            self.old_table = [0u8; 404];
            self.tables_ready = false;
            self.old_dist = [0; 4];
            self.old_dist_ptr = 0;
            self.last_dist = 0;
            self.last_length = 0;
            self.low_dist_rep_count = 0;
            self.prev_low_dist = 0;
        }

        let (ddecode, dbits) = init_rar29_dist_tables();
        let mut br = MsbBitReader::new(compressed);
        let start_window_len = self.window.len();
        let target_window_len = start_window_len + unpacked_size;

        if !self.tables_ready {
            self.read_tables29(&mut br)?;
        }

        while self.window.len() < target_window_len {
            let sym = self.main_tbl.decode(&mut br)? as usize;
            if sym < 256 {
                self.window.push(sym as u8);
            } else if sym == 256 {
                // End-of-block / table switch (UnRAR ReadEndOfBlock)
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
                // RAR3 VM filter block: parse and skip/reject gracefully
                return Err(NzbError::Archive(
                    "RAR4 VM filter bytecode block encountered".into(),
                ));
            } else if sym == 258 {
                if self.last_length != 0 {
                    copy_lz_window(
                        &mut self.window,
                        self.last_dist,
                        self.last_length,
                        target_window_len,
                    )?;
                }
            } else if (259..263).contains(&sym) {
                let idx = (self.old_dist_ptr.wrapping_sub(sym - 258)) & 3;
                let dist = self.old_dist[idx];
                // Move selected distance to most-recent position
                let mut cur = idx;
                while cur != self.old_dist_ptr {
                    let prev = (cur.wrapping_sub(1)) & 3;
                    self.old_dist[cur] = self.old_dist[prev];
                    cur = prev;
                }
                self.old_dist[self.old_dist_ptr] = dist;

                let len_slot = self.rep_len_tbl.decode(&mut br)? as usize;
                let mut length = LDECODE[len_slot] + 2;
                let lbits = LBITS[len_slot];
                if lbits > 0 {
                    length += br.read_bits(lbits)? as usize;
                }
                self.last_dist = dist;
                self.last_length = length;
                copy_lz_window(&mut self.window, dist, length, target_window_len)?;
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
                copy_lz_window(&mut self.window, dist, 2, target_window_len)?;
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
                copy_lz_window(&mut self.window, dist, length, target_window_len)?;
            } else {
                return Err(NzbError::Archive(format!(
                    "Invalid RAR 2.9 main symbol {sym}"
                )));
            }
        }

        let produced = self.window.len().saturating_sub(start_window_len);
        if produced != unpacked_size {
            return Err(NzbError::Archive(format!(
                "RAR 2.9 decompressed length mismatch: expected {unpacked_size}, got {produced}"
            )));
        }
        Ok(self.window[start_window_len..target_window_len].to_vec())
    }

    fn insert_old_dist(&mut self, dist: usize) {
        self.old_dist_ptr = (self.old_dist_ptr + 1) & 3;
        self.old_dist[self.old_dist_ptr] = dist;
    }

    fn read_tables29(&mut self, br: &mut MsbBitReader<'_>) -> Result<()> {
        const NC: usize = 299;
        const DC: usize = 60;
        const LDC: usize = 17;
        const RC: usize = 28;
        const BC: usize = 20;
        const TOTAL: usize = NC + DC + LDC + RC; // 404

        br.align_byte();
        let is_ppmd = br.read_bits(1)? != 0;
        if is_ppmd {
            return Err(NzbError::Archive(
                "RAR 2.9 PPMd sub-block not supported in pure-Rust LZ decoder".into(),
            ));
        }

        self.low_dist_rep_count = 0;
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
                    br.read_bits(2)? as usize + 3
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

/// Pure-Rust RAR 2.0 (`UnpVer == 20`) LZ77 + Canonical Huffman decoder.
pub fn decompress_rar20_stream(compressed: &[u8], unpacked_size: usize) -> Result<Vec<u8>> {
    const NC20: usize = 298;
    const DC20: usize = 48;
    const RC20: usize = 28;
    const BC20: usize = 19;
    const TOTAL20: usize = NC20 + DC20 + RC20; // 374

    let mut br = MsbBitReader::new(compressed);
    let mut old_table = [0u8; TOTAL20];
    let mut out = Vec::with_capacity(unpacked_size);
    let mut old_dist = [0usize; 4];
    let mut old_dist_ptr = 0usize;
    let mut last_dist = 0usize;
    let mut last_length = 0usize;

    let read_tables20 = |br: &mut MsbBitReader<'_>, old_table: &mut [u8; TOTAL20]| -> Result<(CanonHuff, CanonHuff, CanonHuff)> {
        br.align_byte();
        let is_audio = br.read_bits(1)? != 0;
        if is_audio {
            return Err(NzbError::Archive("RAR 2.0 audio block not supported".into()));
        }
        let keep_old = br.read_bits(1)? != 0;
        if !keep_old {
            *old_table = [0u8; TOTAL20];
        }
        let mut bit_lengths = [0u8; BC20];
        for b in &mut bit_lengths {
            *b = br.read_bits(4)? as u8;
        }
        let pre = CanonHuff::from_lengths(&bit_lengths)?;
        let mut table = [0u8; TOTAL20];
        let mut idx = 0;
        while idx < TOTAL20 {
            let sym = pre.decode(br)? as usize;
            if sym < 16 {
                table[idx] = (old_table[idx] + sym as u8) & 15;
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
        *old_table = table;
        Ok((
            CanonHuff::from_lengths(&table[0..NC20])?,
            CanonHuff::from_lengths(&table[NC20..NC20 + DC20])?,
            CanonHuff::from_lengths(&table[NC20 + DC20..TOTAL20])?,
        ))
    };

    let (mut main_tbl, mut dist_tbl, mut rep_tbl) = read_tables20(&mut br, &mut old_table)?;

    while out.len() < unpacked_size {
        let sym = main_tbl.decode(&mut br)? as usize;
        if sym < 256 {
            out.push(sym as u8);
        } else if sym == 269 {
            let (m, d, r) = read_tables20(&mut br, &mut old_table)?;
            main_tbl = m;
            dist_tbl = d;
            rep_tbl = r;
        } else if sym == 256 {
            if last_length > 0 {
                copy_lz_window(&mut out, last_dist, last_length, unpacked_size)?;
            }
        } else if (257..261).contains(&sym) {
            let idx = (old_dist_ptr.wrapping_sub(sym - 256)) & 3;
            let dist = old_dist[idx];
            let mut cur = idx;
            while cur != old_dist_ptr {
                let prev = (cur.wrapping_sub(1)) & 3;
                old_dist[cur] = old_dist[prev];
                cur = prev;
            }
            old_dist[old_dist_ptr] = dist;
            let len_slot = rep_tbl.decode(&mut br)? as usize;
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
            last_dist = dist;
            last_length = length;
            copy_lz_window(&mut out, dist, length, unpacked_size)?;
        } else if (261..269).contains(&sym) {
            let sd_idx = sym - 261;
            let mut dist = SDDECODE[sd_idx] + 1;
            if SDBITS[sd_idx] > 0 {
                dist += br.read_bits(SDBITS[sd_idx])? as usize;
            }
            old_dist_ptr = (old_dist_ptr + 1) & 3;
            old_dist[old_dist_ptr] = dist;
            last_dist = dist;
            last_length = 2;
            copy_lz_window(&mut out, dist, 2, unpacked_size)?;
        } else if (270..298).contains(&sym) {
            let len_slot = sym - 270;
            let mut length = LDECODE[len_slot] + 3;
            if LBITS[len_slot] > 0 {
                length += br.read_bits(LBITS[len_slot])? as usize;
            }
            let dist_slot = dist_tbl.decode(&mut br)? as usize;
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
            old_dist_ptr = (old_dist_ptr + 1) & 3;
            old_dist[old_dist_ptr] = dist;
            last_dist = dist;
            last_length = length;
            copy_lz_window(&mut out, dist, length, unpacked_size)?;
        } else {
            return Err(NzbError::Archive(format!("Invalid RAR 2.0 symbol {sym}")));
        }
    }

    if out.len() != unpacked_size {
        return Err(NzbError::Archive(format!(
            "RAR 2.0 decompressed length mismatch: expected {unpacked_size}, got {}",
            out.len()
        )));
    }
    Ok(out)
}

/// Encode bytes into a 100% spec-compliant RAR 2.9 (`UnpVer == 29`) LZ77 + Canonical Huffman stream
/// (verifiable by independent RAR4 unpackers such as `bsdtar`/`libarchive` and `unrar`!).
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

    // Pre-code lengths (20 x 4 bits): 8 symbols (0, 3, 4, 8, 9, 16, 18, 19) get length 3 -> Kraft sum = 8/8 = 1.0!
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

    // Main table (299) with EXACT Kraft sum 1.0:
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

    let (ddecode, dbits) = init_rar29_dist_tables();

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

fn copy_lz_window(window: &mut Vec<u8>, dist: usize, length: usize, limit: usize) -> Result<()> {
    if dist == 0 || dist > window.len() {
        return Err(NzbError::Archive(format!(
            "Invalid RAR4 LZ distance {dist} at window pos {}",
            window.len()
        )));
    }
    for _ in 0..length {
        if window.len() >= limit {
            break;
        }
        let b = window[window.len() - dist];
        window.push(b);
    }
    Ok(())
}
