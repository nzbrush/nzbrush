//! Suspendable push-based RAR4 (`UnpVer == 29` and `UnpVer == 20 / 26`) incremental stream
//! decompressor for cross-volume `DirectUnpacker` extraction.
//!
//! Wraps [`Rar29Decoder`] (LZ77 + Canonical Huffman + PPMd-H + RarVM filters) and [`Rar20Decoder`]
//! (LZ77 + 1..=4-channel Audio + Canonical Huffman) over [`ChunkedBitReader`] with atomic
//! LZ checkpoints and bounded PPMd lookahead across volume split boundaries.

use super::super::bitstream::{BitSource, ChunkedBitReader};
use super::super::crypto::is_cancelled;
use super::super::vm::VM_MEMSIZE;
use super::rar20::Rar20Decoder;
use super::rar29::{Rar29Decoder, Rar29StepOutcome};
use crate::error::{NzbError, Result};
use std::io::Write;
use std::sync::atomic::AtomicBool;

/// Outcome of an incremental RAR4 streaming decode step or finalization call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rar4StreamStatus {
    /// All currently buffered compressed input was processed cleanly.
    Ok,
    /// A PPMd VM command needs the complete stream. The caller must discard partial output and use
    /// disk-slice `decode_rar_file_to_file` once all volume chunks have arrived.
    FallbackPpmd,
}

struct CallbackWriter<F> {
    on_chunk: F,
    cb_err: Option<NzbError>,
}

impl<F> CallbackWriter<F> {
    #[inline]
    fn new(on_chunk: F) -> Self {
        Self {
            on_chunk,
            cb_err: None,
        }
    }

    #[inline]
    fn take_err(&mut self, fallback: NzbError) -> NzbError {
        self.cb_err.take().unwrap_or(fallback)
    }

    #[inline]
    fn handle_step_err(
        &mut self,
        step_err: NzbError,
        needs_more_input: bool,
        output_failed: &mut bool,
    ) -> Result<()> {
        if let Some(cb_e) = self.cb_err.take() {
            *output_failed = true;
            return Err(cb_e);
        }
        if needs_more_input {
            return Ok(());
        }
        Err(step_err)
    }
}

impl<F: FnMut(&[u8]) -> Result<()>> Write for CallbackWriter<F> {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if !buf.is_empty() {
            if let Err(e) = (self.on_chunk)(buf) {
                self.cb_err = Some(e);
                return Err(std::io::Error::other("RAR4 stream output callback failed"));
            }
        }
        Ok(buf.len())
    }

    #[inline]
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

enum Rar4StreamEngine {
    Rar29 {
        dec: Box<Rar29Decoder>,
        decoded_in_file: u64,
        max_decoded_guard: u64,
        stream_ended: bool,
    },
    Rar20 {
        dec: Box<Rar20Decoder>,
        produced: u64,
    },
}

/// Push-based, suspendable non-solid RAR4 compressed stream decoder (`UnpVer >= 20`).
pub struct Rar4StreamDecoder {
    br: ChunkedBitReader,
    unpacked_size: u64,
    engine: Rar4StreamEngine,
    finished: bool,
    output_failed: bool,
    fallback_ppmd: bool,
}

impl Rar4StreamDecoder {
    /// Create a fresh non-solid streaming RAR4 decoder for a member of `unpacked_size` bytes.
    pub fn new(unpacked_size: u64, unp_ver: u8) -> Result<Self> {
        if unp_ver < 20 {
            return Err(NzbError::Archive(format!(
                "Unsupported legacy RAR compression version {unp_ver}"
            )));
        }
        let engine = if unp_ver == 20 || unp_ver == 26 {
            let mut dec = Box::new(Rar20Decoder::new());
            dec.prepare_file(false);
            Rar4StreamEngine::Rar20 { dec, produced: 0 }
        } else {
            let mut dec = Box::new(Rar29Decoder::new());
            dec.prepare_file(false);
            let max_decoded_guard = unpacked_size
                .saturating_mul(2)
                .saturating_add((VM_MEMSIZE as u64) * 2);
            Rar4StreamEngine::Rar29 {
                dec,
                decoded_in_file: 0,
                max_decoded_guard,
                stream_ended: false,
            }
        };
        Ok(Self {
            br: ChunkedBitReader::new(),
            unpacked_size,
            engine,
            finished: unpacked_size == 0,
            output_failed: false,
            fallback_ppmd: false,
        })
    }

    /// Update the expected unpacked byte length if a continuation header reports a larger size.
    pub fn set_unpacked_size(&mut self, unpacked_size: u64) {
        self.unpacked_size = unpacked_size;
        if let Rar4StreamEngine::Rar29 {
            max_decoded_guard, ..
        } = &mut self.engine
        {
            *max_decoded_guard = unpacked_size
                .saturating_mul(2)
                .saturating_add((VM_MEMSIZE as u64) * 2);
        }
        if unpacked_size > 0 && self.finished {
            let cur = self.written_bytes();
            if cur < unpacked_size {
                self.finished = false;
            }
        }
    }

    #[inline]
    fn written_bytes(&self) -> u64 {
        match &self.engine {
            Rar4StreamEngine::Rar29 { dec, .. } => dec.written_file_size,
            Rar4StreamEngine::Rar20 { produced, .. } => *produced,
        }
    }

    /// Append newly arrived (and, if encrypted, already AES-128-CBC decrypted) compressed bytes.
    pub fn feed(&mut self, compressed_chunk: &[u8]) {
        if !self.fallback_ppmd && !self.output_failed {
            self.br.feed(compressed_chunk);
        }
    }

    /// Decode all complete atomic symbols/blocks currently buffered and collect newly ready
    /// plaintext bytes into a `Vec<u8>`.
    pub fn decode_available(&mut self) -> Result<(Rar4StreamStatus, Vec<u8>)> {
        let mut out = Vec::new();
        let status = self.decode_available_with(None, |chunk| {
            out.extend_from_slice(chunk);
            Ok(())
        })?;
        Ok((status, out))
    }

    /// Decode all complete atomic symbols/blocks currently buffered and emit ready plaintext
    /// incrementally to `on_chunk` (respecting pending RarVM filter block boundaries).
    pub fn decode_available_with<F>(
        &mut self,
        cancel: Option<&AtomicBool>,
        on_chunk: F,
    ) -> Result<Rar4StreamStatus>
    where
        F: FnMut(&[u8]) -> Result<()>,
    {
        if self.fallback_ppmd {
            return Ok(Rar4StreamStatus::FallbackPpmd);
        }
        if self.output_failed {
            return Err(NzbError::Archive(
                "RAR4 decoder output previously failed".into(),
            ));
        }
        if self.finished {
            return Ok(Rar4StreamStatus::Ok);
        }

        let mut writer = CallbackWriter::new(on_chunk);
        match &mut self.engine {
            Rar4StreamEngine::Rar29 {
                dec,
                decoded_in_file,
                max_decoded_guard,
                stream_ended,
            } => {
                dec.window.ensure_allocated();
                let mut cancel_tick = 0u32;
                while !*stream_ended {
                    if (cancel_tick & 0x3FFF) == 0 && is_cancelled(cancel) {
                        return Err(NzbError::Cancelled);
                    }
                    cancel_tick = cancel_tick.wrapping_add(1);

                    if !dec.tables_ready && !dec.ppm_mode {
                        let mark = self.br.checkpoint();
                        if let Err(err) = dec.read_tables29(&mut self.br) {
                            if self.br.needs_more_input() {
                                self.br.restore(mark);
                                break;
                            }
                            return Err(err);
                        }
                    }
                    if dec.vm.has_pending_filters()
                        && dec.written_file_size + (dec.window.pending_bytes() as u64)
                            >= self.unpacked_size
                        && dec.has_ready_pending_filter()
                    {
                        if let Err(e) = dec.flush_output(&mut writer, false) {
                            self.output_failed = true;
                            return Err(writer.take_err(e));
                        }
                    }
                    if dec.written_file_size > self.unpacked_size
                        || *decoded_in_file > *max_decoded_guard
                    {
                        return Err(NzbError::Archive(format!(
                            "RAR 2.9 decompressed stream exceeded expected size {}",
                            self.unpacked_size
                        )));
                    }

                    let at_expected_no_filters = !dec.vm.has_pending_filters()
                        && dec.written_file_size + (dec.window.pending_bytes() as u64)
                            >= self.unpacked_size;
                    if at_expected_no_filters {
                        if self.br.is_eof() {
                            if !dec.ppm_mode && matches!(dec.main_tbl.decode(&mut self.br), Ok(256))
                            {
                                if let Ok(0) = self.br.read_bits(1) {
                                    if let Ok(bit1) = self.br.read_bits(1) {
                                        dec.tables_ready = bit1 == 0;
                                    }
                                }
                            }
                            *stream_ended = true;
                        }
                        break;
                    }

                    if dec.ppm_mode
                        && !self.br.is_eof()
                        && self.br.remaining_bits() / 8 < dec.ppm_step_lookahead()
                    {
                        break;
                    }
                    let mark = self.br.checkpoint();
                    let ppm_step = dec.ppm_mode;
                    let step = if ppm_step {
                        dec.decode_ppm_step(
                            &mut self.br,
                            self.unpacked_size,
                            decoded_in_file,
                            &mut writer,
                        )
                    } else {
                        dec.decode_lz29_streaming_step(
                            &mut self.br,
                            self.unpacked_size,
                            *max_decoded_guard,
                            decoded_in_file,
                            &mut writer,
                        )
                    };
                    match step {
                        Ok(Rar29StepOutcome::Continue) => {}
                        Ok(Rar29StepOutcome::EndOfFileBlock) => {
                            *stream_ended = true;
                            break;
                        }
                        Ok(Rar29StepOutcome::PpmdUnsupportedInStream) => {
                            self.fallback_ppmd = true;
                            return Ok(Rar4StreamStatus::FallbackPpmd);
                        }
                        Err(e) if ppm_step => {
                            // PPMd state cannot be rewound. A failed step must never
                            // resume from the old bit offset with a changed model.
                            self.output_failed = true;
                            return Err(writer.take_err(e));
                        }
                        Err(e) => {
                            writer.handle_step_err(
                                e,
                                self.br.needs_more_input(),
                                &mut self.output_failed,
                            )?;
                            self.br.restore(mark);
                            break;
                        }
                    }
                }

                if *stream_ended && !self.br.is_eof() {
                    if let Err(e) = dec.flush_output(&mut writer, true) {
                        self.output_failed = true;
                        return Err(writer.take_err(e));
                    }
                    if dec.written_file_size != self.unpacked_size {
                        return Err(NzbError::Archive(format!(
                            "RAR 2.9 decompressed length mismatch: expected {}, got {}",
                            self.unpacked_size, dec.written_file_size
                        )));
                    }
                    self.finished = true;
                } else if !self.br.is_eof() {
                    while dec.vm.has_pending_filters()
                        && !dec.has_any_next_window_filter()
                        && dec.has_ready_pending_filter()
                    {
                        if let Err(e) = dec.flush_output(&mut writer, false) {
                            self.output_failed = true;
                            return Err(writer.take_err(e));
                        }
                    }
                    if !dec.vm.has_pending_filters() && dec.window.pending_bytes() > 0 {
                        if let Err(e) = dec.flush_output(&mut writer, false) {
                            self.output_failed = true;
                            return Err(writer.take_err(e));
                        }
                    }
                }
                Ok(Rar4StreamStatus::Ok)
            }
            Rar4StreamEngine::Rar20 { dec, produced } => {
                dec.window.ensure_allocated();
                if !dec.tables_ready {
                    let mark = self.br.checkpoint();
                    if let Err(e) = dec.read_tables20(&mut self.br) {
                        if self.br.needs_more_input() {
                            self.br.restore(mark);
                            return Ok(Rar4StreamStatus::Ok);
                        }
                        return Err(e);
                    }
                }

                let mut cancel_tick = 0u32;
                while *produced < self.unpacked_size {
                    if (cancel_tick & 0x3FFF) == 0 && is_cancelled(cancel) {
                        return Err(NzbError::Cancelled);
                    }
                    cancel_tick = cancel_tick.wrapping_add(1);

                    let mark = self.br.checkpoint();
                    if let Err(e) = dec.decode_rar20_streaming_step(
                        &mut self.br,
                        self.unpacked_size,
                        produced,
                        &mut writer,
                    ) {
                        writer.handle_step_err(
                            e,
                            self.br.needs_more_input(),
                            &mut self.output_failed,
                        )?;
                        self.br.restore(mark);
                        break;
                    }
                }

                if dec.window.pending_bytes() > 0 {
                    if let Err(e) = dec.window.flush_to(&mut writer) {
                        self.output_failed = true;
                        return Err(writer.take_err(e));
                    }
                }
                if *produced == self.unpacked_size {
                    self.finished = true;
                }
                Ok(Rar4StreamStatus::Ok)
            }
        }
    }

    /// Finalize the stream after the final volume chunk has been fed, collecting any remaining
    /// plaintext bytes into a `Vec<u8>`.
    pub fn finish(&mut self) -> Result<(Rar4StreamStatus, Vec<u8>)> {
        let mut tail = Vec::new();
        let status = self.finish_with(None, |chunk| {
            tail.extend_from_slice(chunk);
            Ok(())
        })?;
        Ok((status, tail))
    }

    /// Finalize the stream after the final volume chunk has been fed (`split_after == false`),
    /// draining all remaining buffered symbols, flushing any final RarVM filters, and verifying
    /// exact `unpacked_size` completion.
    pub fn finish_with<F>(
        &mut self,
        cancel: Option<&AtomicBool>,
        mut on_chunk: F,
    ) -> Result<Rar4StreamStatus>
    where
        F: FnMut(&[u8]) -> Result<()>,
    {
        if self.fallback_ppmd {
            return Ok(Rar4StreamStatus::FallbackPpmd);
        }
        if self.output_failed {
            return Err(NzbError::Archive(
                "RAR4 decoder output previously failed".into(),
            ));
        }
        self.br.set_eof();
        if !self.finished {
            let status = self.decode_available_with(cancel, &mut on_chunk)?;
            if status == Rar4StreamStatus::FallbackPpmd {
                return Ok(Rar4StreamStatus::FallbackPpmd);
            }
        }
        if is_cancelled(cancel) {
            return Err(NzbError::Cancelled);
        }

        let mut writer = CallbackWriter::new(on_chunk);
        match &mut self.engine {
            Rar4StreamEngine::Rar29 { dec, .. } => {
                if !self.finished {
                    if let Err(e) = dec.flush_output(&mut writer, true) {
                        self.output_failed = true;
                        return Err(writer.take_err(e));
                    }
                }
                if dec.written_file_size != self.unpacked_size {
                    return Err(NzbError::Archive(format!(
                        "RAR 2.9 decompressed length mismatch: expected {}, got {}",
                        self.unpacked_size, dec.written_file_size
                    )));
                }
            }
            Rar4StreamEngine::Rar20 { dec, produced } => {
                if dec.window.pending_bytes() > 0 {
                    if let Err(e) = dec.window.flush_to(&mut writer) {
                        self.output_failed = true;
                        return Err(writer.take_err(e));
                    }
                }
                if *produced != self.unpacked_size {
                    return Err(NzbError::Archive(format!(
                        "RAR 2.0 decompressed length mismatch: expected {}, got {}",
                        self.unpacked_size, *produced
                    )));
                }
            }
        }
        self.finished = true;
        Ok(Rar4StreamStatus::Ok)
    }
}
