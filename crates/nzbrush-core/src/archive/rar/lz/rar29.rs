//! RAR 2.9 / 3.x / 4.x (`UnpVer == 29`) streaming LZ77, Canonical Huffman, PPMd-H,
//! and RarVM filter decoder, plus spec-compliant RAR 2.9 encoder.

use super::super::bitstream::{BitSource, ChunkedBitReader, MsbBitReader, StreamingBitReader};
use super::super::ppmd::ModelPpm;
use super::super::vm::{RarVmEngine, VM_MEMSIZE};
use super::huffman::{CanonHuff, LBITS, LDECODE, SDBITS, SDDECODE};
use super::window::SlidingWindow;
use crate::error::{NzbError, Result};
use std::io::{Read, Write};

const RAR29_WINDOW_SIZE: usize = 1 << 22; // 4 MiB max RAR 2.9 / 3.x / 4.x dictionary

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

pub(super) const RAR29_DIST_TABLES: ([usize; 60], [usize; 60]) = build_rar29_dist_tables();

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Rar29StepOutcome {
    Continue,
    EndOfFileBlock,
    PpmdUnsupportedInStream,
}

/// Stateful streaming RAR 2.9 / RAR 3.x / RAR 4.x (`UnpVer == 29`) LZ77, Canonical Huffman,
/// PPMd-H, and RarVM filter decoder with a fixed 4 MiB circular sliding window supporting solid
/// archives across consecutive files.
pub struct Rar29Decoder {
    // The public RAR4 slice API carries its solid context here. Allocate only for v15.
    legacy15: Option<Box<super::rar15::Decoder>>,
    pub(super) window: SlidingWindow,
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
    pub(super) ppm_mode: bool,
    ppm_esc_char: u8,
    ppm: ModelPpm,
    pub(super) vm: RarVmEngine,
    pub(super) written_file_size: u64,
}

impl Default for Rar29Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Rar29Decoder {
    pub(super) fn prepare_chunk(&mut self, br: &mut ChunkedBitReader) -> Result<bool> {
        self.window.ensure_allocated();
        if !self.tables_ready && !self.ppm_mode {
            let mark = br.checkpoint();
            if let Err(err) = self.read_tables29(br) {
                if br.needs_more_input() {
                    br.restore(mark);
                    return Ok(false);
                }
                return Err(err);
            }
        }

        Ok(true)
    }
    pub(super) fn consume_optional_end<B: BitSource>(&mut self, br: &mut B) {
        if self.ppm_mode {
            return;
        }
        if let Ok(256) = self.main_tbl.decode(br) {
            if let Ok(0) = br.read_bits(1) {
                if let Ok(bit1) = br.read_bits(1) {
                    self.tables_ready = bit1 == 0;
                }
            }
        }
    }
    pub(super) fn reached_output_size(&self, expected: u64) -> bool {
        self.written_file_size + self.window.pending_bytes() as u64 >= expected
    }
    pub(super) fn can_flush_unfiltered(&self) -> bool {
        !self.vm.has_pending_filters() && self.window.pending_bytes() > 0
    }

    pub(crate) fn decode_legacy15<R: Read, W: Write>(
        &mut self,
        reader: R,
        size: u64,
        solid: bool,
        out: &mut W,
    ) -> Result<u64> {
        self.legacy15
            .get_or_insert_with(Default::default)
            .decode(reader, size, solid, out)
    }

    pub fn new() -> Self {
        Self::with_window_size(RAR29_WINDOW_SIZE)
    }

    pub(crate) fn with_window_size(window_size: usize) -> Self {
        let size = window_size
            .saturating_add(1024)
            .next_power_of_two()
            .clamp(512 * 1024, RAR29_WINDOW_SIZE);
        Self {
            legacy15: None,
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
            ppm_mode: false,
            ppm_esc_char: 2,
            ppm: ModelPpm::new(),
            vm: RarVmEngine::new(),
            written_file_size: 0,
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

    #[inline]
    pub(super) fn has_ready_pending_filter(&self) -> bool {
        self.window.bytes_until_first_pending_filter_end(&self.vm) == Some(0)
    }

    #[inline]
    pub(super) fn has_any_next_window_filter(&self) -> bool {
        self.vm.has_any_next_window_filter()
    }

    #[inline]
    pub(super) fn flush_output<W: Write>(&mut self, out: &mut W, final_flush: bool) -> Result<()> {
        self.window
            .flush_with_vm(&mut self.vm, &mut self.written_file_size, out, final_flush)
    }

    #[inline]
    fn push_byte_29<W: Write>(&mut self, b: u8, out: &mut W) -> Result<()> {
        if self.window.needs_flush(self.vm.has_pending_filters()) {
            self.flush_output(out, false)?;
        }
        self.window.push_byte_raw(b);
        if self.window.needs_flush(self.vm.has_pending_filters()) {
            self.flush_output(out, false)?;
        }
        Ok(())
    }

    #[inline]
    fn copy_match_29<W: Write>(&mut self, dist: usize, length: usize, out: &mut W) -> Result<u64> {
        self.window
            .copy_match_with_vm(dist, length, &mut self.vm, &mut self.written_file_size, out)
    }

    fn read_vm_code<B: BitSource>(&mut self, br: &mut B) -> Result<()> {
        let first_byte = br.read_bits(8)? as u8;
        let mut length = ((first_byte & 7) as usize) + 1;
        if length == 7 {
            length = (br.read_bits(8)? as usize) + 7;
        } else if length == 8 {
            length = br.read_bits(16)? as usize;
        }
        if length == 0 {
            return Err(NzbError::Archive("Empty RAR4 VM filter block".into()));
        }
        let mut vm_code = vec![0u8; length];
        for b in &mut vm_code {
            *b = br.read_bits(8)? as u8;
        }
        self.window.add_vm_code(&mut self.vm, first_byte, &vm_code)
    }

    fn read_vm_code_ppm<B: BitSource>(&mut self, br: &mut B) -> Result<()> {
        let fb = self.ppm.decode_char(br)?;
        if fb < 0 {
            return Err(NzbError::Archive("Truncated RAR4 PPMd VM header".into()));
        }
        let first_byte = fb as u8;
        let mut length = ((first_byte & 7) as usize) + 1;
        if length == 7 {
            let b1 = self.ppm.decode_char(br)?;
            if b1 < 0 {
                return Err(NzbError::Archive("Truncated RAR4 PPMd VM length".into()));
            }
            length = (b1 as usize) + 7;
        } else if length == 8 {
            let b1 = self.ppm.decode_char(br)?;
            let b2 = self.ppm.decode_char(br)?;
            if b1 < 0 || b2 < 0 {
                return Err(NzbError::Archive("Truncated RAR4 PPMd VM length".into()));
            }
            length = ((b1 as usize) << 8) | (b2 as usize);
        }
        if length == 0 {
            return Err(NzbError::Archive("Empty RAR4 PPMd VM filter block".into()));
        }
        let mut vm_code = vec![0u8; length];
        for b in &mut vm_code {
            let ch = self.ppm.decode_char(br)?;
            if ch < 0 {
                return Err(NzbError::Archive("Truncated RAR4 PPMd VM payload".into()));
            }
            *b = ch as u8;
        }
        self.window.add_vm_code(&mut self.vm, first_byte, &vm_code)
    }

    pub(super) fn prepare_file(&mut self, solid: bool) {
        self.window.ensure_allocated();
        self.written_file_size = 0;
        if !solid {
            self.window.reset();
            self.old_table = [0u8; 404];
            self.tables_ready = false;
            self.old_dist = [0; 4];
            self.last_dist = 0;
            self.last_length = 0;
            self.low_dist_rep_count = 0;
            self.prev_low_dist = 0;
            self.ppm_mode = false;
            self.ppm_esc_char = 2;
            self.vm.init_filters();
        } else {
            self.vm.reset_prg_stack();
        }
    }

    #[inline]
    fn literal_run_budget(
        &self,
        unpacked_size: u64,
        max_decoded_guard: u64,
        decoded_in_file: u64,
    ) -> Result<(u64, usize)> {
        let has_filters = self.vm.has_pending_filters();
        let flush_thresh = self.window.flush_threshold(has_filters);
        let max_bytes = if has_filters {
            let guard_rem = max_decoded_guard.saturating_sub(decoded_in_file);
            match self.window.bytes_until_first_pending_filter_end(&self.vm) {
                Some(n) if n > 0 => guard_rem.min(n as u64),
                _ => guard_rem,
            }
        } else {
            unpacked_size
                .saturating_sub(self.written_file_size + (self.window.pending_bytes() as u64))
        };
        if max_bytes == 0 {
            return Err(NzbError::Archive(format!(
                "RAR 2.9 decompressed length overflow beyond {unpacked_size}"
            )));
        }
        Ok((max_bytes, flush_thresh))
    }

    /// Esc 4 is the longest fixed command: escape, opcode, three distance
    /// symbols and a length. Never start one with only a partial input budget.
    pub(super) fn ppm_step_lookahead(&self) -> usize {
        6 * self.ppm.symbol_lookahead()
    }

    pub(super) fn decode_ppm_step<B: BitSource, W: Write>(
        &mut self,
        br: &mut B,
        unpacked_size: u64,
        decoded_in_file: &mut u64,
        out: &mut W,
    ) -> Result<Rar29StepOutcome> {
        let ch = self.ppm.decode_char(br)?;
        if ch < 0 {
            self.ppm.cleanup();
            self.ppm_mode = false;
            return Err(NzbError::Archive("Invalid RAR 2.9 PPMd symbol".into()));
        }
        let ch_u8 = ch as u8;
        if ch_u8 == self.ppm_esc_char {
            let next_ch = self.ppm.decode_char(br)?;
            match next_ch {
                0 => {
                    // The escape is committed. Read the new table separately so
                    // a split header never requires rolling back the PPMd model.
                    self.ppm_mode = false;
                    self.tables_ready = false;
                    return Ok(Rar29StepOutcome::Continue);
                }
                2 => return Ok(Rar29StepOutcome::EndOfFileBlock),
                -1 => {
                    self.ppm.cleanup();
                    self.ppm_mode = false;
                    return Err(NzbError::Archive(
                        "Truncated RAR 2.9 PPMd escape sequence".into(),
                    ));
                }
                3 => {
                    // VM programs can consume up to 65535 decoded symbols.
                    // Replay from disk for this rare unbounded streaming step.
                    if br.is_streaming_incomplete() {
                        return Ok(Rar29StepOutcome::PpmdUnsupportedInStream);
                    }
                    self.read_vm_code_ppm(br)?;
                    return Ok(Rar29StepOutcome::Continue);
                }
                4 => {
                    let mut dist = 0usize;
                    for _ in 0..3 {
                        let b = self.ppm.decode_char(br)?;
                        if b < 0 {
                            return Err(NzbError::Archive(
                                "Truncated RAR 2.9 PPMd LZ distance".into(),
                            ));
                        }
                        dist = (dist << 8) | (b as usize);
                    }
                    let len_b = self.ppm.decode_char(br)?;
                    if len_b < 0 {
                        return Err(NzbError::Archive("Truncated RAR 2.9 PPMd LZ length".into()));
                    }
                    let length = self.clamp_match_len((len_b as usize) + 32, unpacked_size)?;
                    *decoded_in_file += self.copy_match_29(dist + 2, length, out)?;
                    return Ok(Rar29StepOutcome::Continue);
                }
                5 => {
                    let len_b = self.ppm.decode_char(br)?;
                    if len_b < 0 {
                        return Err(NzbError::Archive(
                            "Truncated RAR 2.9 PPMd RLE length".into(),
                        ));
                    }
                    let length = self.clamp_match_len((len_b as usize) + 4, unpacked_size)?;
                    *decoded_in_file += self.copy_match_29(1, length, out)?;
                    return Ok(Rar29StepOutcome::Continue);
                }
                _ => {}
            }
        }
        self.push_byte_29(ch_u8, out)?;
        *decoded_in_file += 1;
        Ok(Rar29StepOutcome::Continue)
    }

    /// Execute one atomic suspendable RAR 2.9 LZ step over `ChunkedBitReader`.
    /// Never mutates decoder state until all bits required by the step have been read.
    pub(super) fn decode_lz29_streaming_step<W: Write>(
        &mut self,
        br: &mut ChunkedBitReader,
        unpacked_size: u64,
        max_decoded_guard: u64,
        decoded_in_file: &mut u64,
        out: &mut W,
    ) -> Result<Rar29StepOutcome> {
        let sym = self.main_tbl.decode(br)? as usize;
        if sym < 256 {
            let has_filters = self.vm.has_pending_filters();
            if self.window.needs_flush(has_filters) {
                self.flush_output(out, false)?;
            }
            let (max_bytes, flush_thresh) =
                self.literal_run_budget(unpacked_size, max_decoded_guard, *decoded_in_file)?;
            let written = self.window.push_literal_and_fast_run(
                sym as u8,
                max_bytes,
                flush_thresh,
                &self.main_tbl,
                br,
            );
            *decoded_in_file += written as u64;
            if self.window.needs_flush(self.vm.has_pending_filters()) {
                self.flush_output(out, false)?;
            }
            return Ok(Rar29StepOutcome::Continue);
        }
        self.decode_non_literal_lz29_sym(sym, br, unpacked_size, decoded_in_file, out)
    }

    fn decode_non_literal_lz29_sym<B: BitSource, W: Write>(
        &mut self,
        sym: usize,
        br: &mut B,
        unpacked_size: u64,
        decoded_in_file: &mut u64,
        out: &mut W,
    ) -> Result<Rar29StepOutcome> {
        let (ref ddecode, ref dbits) = RAR29_DIST_TABLES;
        if sym == 256 {
            // End-of-block / table switch (ReadEndOfBlock)
            let bit0 = br.read_bits(1)?;
            if bit0 == 1 {
                self.read_tables29(br)?;
                return Ok(Rar29StepOutcome::Continue);
            }
            let bit1 = br.read_bits(1)?;
            self.tables_ready = bit1 == 0;
            Ok(Rar29StepOutcome::EndOfFileBlock)
        } else if sym == 257 {
            self.read_vm_code(br)?;
            Ok(Rar29StepOutcome::Continue)
        } else if sym == 258 {
            if self.last_length != 0 {
                let len = self.clamp_match_len(self.last_length, unpacked_size)?;
                *decoded_in_file += self.copy_match_29(self.last_dist, len, out)?;
            }
            Ok(Rar29StepOutcome::Continue)
        } else if (259..263).contains(&sym) {
            let len_slot = self.rep_len_tbl.decode(br)? as usize;
            let mut length = LDECODE[len_slot] + 2;
            let lbits = LBITS[len_slot];
            if lbits > 0 {
                length += br.read_bits(lbits)? as usize;
            }
            // Mutate old_dist only after all bitstream reads for this repeat-match succeed.
            let idx = sym - 259; // 0 = most recent, 1 = 2nd, 2 = 3rd, 3 = 4th
            let dist = self.old_dist[idx];
            for k in (1..=idx).rev() {
                self.old_dist[k] = self.old_dist[k - 1];
            }
            self.old_dist[0] = dist;
            self.last_dist = dist;
            self.last_length = length;
            let len = self.clamp_match_len(length, unpacked_size)?;
            *decoded_in_file += self.copy_match_29(dist, len, out)?;
            Ok(Rar29StepOutcome::Continue)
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
            let len = self.clamp_match_len(2, unpacked_size)?;
            *decoded_in_file += self.copy_match_29(dist, len, out)?;
            Ok(Rar29StepOutcome::Continue)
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
            let mut new_rep_count = self.low_dist_rep_count;
            let mut new_prev_ld = self.prev_low_dist;
            if bits > 0 {
                if dist_slot > 9 {
                    if bits > 4 {
                        dist += (br.read_bits(bits - 4)? as usize) << 4;
                    }
                    if new_rep_count > 0 {
                        new_rep_count -= 1;
                        dist += new_prev_ld;
                    } else {
                        let ld = self.low_dist_tbl.decode(br)? as usize;
                        if ld == 16 {
                            new_rep_count = 15;
                            dist += new_prev_ld;
                        } else {
                            dist += ld;
                            new_prev_ld = ld;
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
            self.low_dist_rep_count = new_rep_count;
            self.prev_low_dist = new_prev_ld;
            self.insert_old_dist(dist);
            self.last_dist = dist;
            self.last_length = length;
            let len = self.clamp_match_len(length, unpacked_size)?;
            *decoded_in_file += self.copy_match_29(dist, len, out)?;
            Ok(Rar29StepOutcome::Continue)
        } else {
            Err(NzbError::Archive(format!(
                "Invalid RAR 2.9 main symbol {sym}"
            )))
        }
    }

    fn decode_from_bits<B: BitSource, W: Write>(
        &mut self,
        br: &mut B,
        unpacked_size: u64,
        solid: bool,
        out: &mut W,
    ) -> Result<u64> {
        self.prepare_file(solid);
        if unpacked_size == 0 {
            return Ok(0);
        }

        let max_decoded_guard = unpacked_size
            .saturating_mul(2)
            .saturating_add((VM_MEMSIZE as u64) * 2);
        let mut decoded_in_file = 0u64;

        if !self.tables_ready {
            self.read_tables29(br)?;
        }

        loop {
            if self.vm.has_pending_filters()
                && self.written_file_size + (self.window.pending_bytes() as u64) >= unpacked_size
                && self.has_ready_pending_filter()
            {
                self.flush_output(out, false)?;
            }
            if self.written_file_size > unpacked_size || decoded_in_file > max_decoded_guard {
                return Err(NzbError::Archive(format!(
                    "RAR 2.9 decompressed stream exceeded expected size {unpacked_size}"
                )));
            }
            let at_expected_no_filters = !self.vm.has_pending_filters()
                && self.written_file_size + (self.window.pending_bytes() as u64) >= unpacked_size;

            if self.ppm_mode {
                if at_expected_no_filters {
                    // Already produced all `unpacked_size` bytes with no pending VM filters.
                    // Consume an optional trailing `Esc 2` EOF marker (keeping solid PPMd model
                    // state aligned), but stop cleanly on EOF or AES-128-CBC padding bytes.
                    if let Ok(ch) = self.ppm.decode_char(br) {
                        if ch == self.ppm_esc_char as i32 {
                            let _ = self.ppm.decode_char(br);
                        }
                    }
                    break;
                }
                if self.decode_ppm_step(br, unpacked_size, &mut decoded_in_file, out)?
                    == Rar29StepOutcome::EndOfFileBlock
                {
                    break;
                }
                if !self.ppm_mode {
                    self.read_tables29(br)?;
                }
                continue;
            }

            // LZ mode
            if at_expected_no_filters {
                // Already produced all `unpacked_size` bytes with no pending VM filters.
                // Consume an optional trailing `sym == 256` end-of-block marker (preserving
                // `tables_ready` for solid archives), but stop cleanly on EOF, trailing zero
                // bits in the final byte, or AES-128-CBC padding bytes.
                self.consume_optional_end(br);
                break;
            }
            let mut sym = self.main_tbl.decode(br)? as usize;
            if sym < 256 {
                let has_filters = self.vm.has_pending_filters();
                if self.window.needs_flush(has_filters) {
                    self.flush_output(out, false)?;
                }
                let (max_bytes, flush_thresh) =
                    self.literal_run_budget(unpacked_size, max_decoded_guard, decoded_in_file)?;
                let (written, next_sym) = self.window.decode_literal_run(
                    sym as u8,
                    max_bytes,
                    flush_thresh,
                    &self.main_tbl,
                    br,
                )?;
                decoded_in_file += written as u64;
                if self.window.needs_flush(self.vm.has_pending_filters()) {
                    self.flush_output(out, false)?;
                }
                if let Some(s) = next_sym {
                    sym = s;
                } else {
                    continue;
                }
            }
            if matches!(
                self.decode_non_literal_lz29_sym(
                    sym,
                    br,
                    unpacked_size,
                    &mut decoded_in_file,
                    out,
                )?,
                Rar29StepOutcome::EndOfFileBlock
            ) {
                break;
            }
        }

        self.flush_output(out, true)?;
        if self.written_file_size != unpacked_size {
            return Err(NzbError::Archive(format!(
                "RAR 2.9 decompressed length mismatch: expected {unpacked_size}, got {}",
                self.written_file_size
            )));
        }
        Ok(self.written_file_size)
    }

    #[inline]
    fn clamp_match_len(&self, length: usize, unpacked_size: u64) -> Result<usize> {
        if self.vm.has_pending_filters() {
            Ok(length)
        } else {
            let rem = unpacked_size
                .saturating_sub(self.written_file_size + (self.window.pending_bytes() as u64));
            let clamped = (length as u64).min(rem) as usize;
            if length > 0 && clamped == 0 {
                return Err(NzbError::Archive(format!(
                    "RAR 2.9 decompressed length overflow beyond {unpacked_size}"
                )));
            }
            Ok(clamped)
        }
    }

    fn insert_old_dist(&mut self, dist: usize) {
        self.old_dist[3] = self.old_dist[2];
        self.old_dist[2] = self.old_dist[1];
        self.old_dist[1] = self.old_dist[0];
        self.old_dist[0] = dist;
    }

    /// Decode a RAR 2.9 table block without mutating `self` until all bits have been read and
    /// validated (enabling exact checkpoint/rollback across arbitrary volume boundaries).
    pub(super) fn read_tables29<B: BitSource>(&mut self, br: &mut B) -> Result<()> {
        const NC: usize = 299;
        const DC: usize = 60;
        const LDC: usize = 17;
        const RC: usize = 28;
        const BC: usize = 20;
        const TOTAL: usize = NC + DC + LDC + RC; // 404

        br.align_byte()?;
        let is_ppmd = br.read_bits(1)? != 0;
        if is_ppmd {
            let lo7 = br.read_bits(7)? as u8;
            let max_order_byte = 0x80 | lo7;
            self.ppm
                .decode_init(br, max_order_byte, &mut self.ppm_esc_char)?;
            self.ppm_mode = true;
            // Leave tables_ready = false so the next solid file calls read_tables29 to
            // re-initialize the PPMd range coder (or switch back to LZ).
            self.tables_ready = false;
            return Ok(());
        }

        let keep_old = br.read_bits(1)? != 0;
        let base_old = if keep_old {
            self.old_table
        } else {
            [0u8; TOTAL]
        };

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
                table[idx] = (base_old[idx] + sym as u8) & 15;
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

        let main_tbl = CanonHuff::from_lengths(&table[0..NC])?;
        let dist_tbl = CanonHuff::from_lengths(&table[NC..NC + DC])?;
        let low_dist_tbl = CanonHuff::from_lengths(&table[NC + DC..NC + DC + LDC])?;
        let rep_len_tbl = CanonHuff::from_lengths(&table[NC + DC + LDC..TOTAL])?;

        self.ppm_mode = false;
        self.low_dist_rep_count = 0;
        self.prev_low_dist = 0;
        self.old_table = table;
        self.main_tbl = main_tbl;
        self.dist_tbl = dist_tbl;
        self.low_dist_tbl = low_dist_tbl;
        self.rep_len_tbl = rep_len_tbl;
        self.tables_ready = true;
        Ok(())
    }
}

/// Encode bytes into a 100% spec-compliant RAR 2.9 (`UnpVer == 29`) LZ77 + Canonical Huffman stream.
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
