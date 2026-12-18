//! A RAR5 window stores raw LZ bytes, including across solid file boundaries.
//! Older history is appended to anonymous files only when the declared dictionary
//! exceeds the in-memory allowance. Whole expired chunks close on eviction.
use super::*;
use std::collections::VecDeque;
use std::fs::File;
use std::io::{Seek, SeekFrom};

const MIB: usize = 1024 * 1024;
const RAM_HISTORY: usize = 256 * MIB;
const SLACK: usize = 32 * MIB;
pub(super) const MAX_PENDING: usize = 16 * MIB;
const MAX_WINDOW: usize = RAM_HISTORY + SLACK + MAX_PENDING + 2 * MIB;
pub(super) const FLUSH_STEP: usize = 4 * MIB;

struct Segment {
    start: u64,
    len: u64,
    file: File,
}

#[derive(Default)]
pub(super) struct History {
    chunks: VecDeque<Segment>,
    end: u64,
}

impl History {
    fn append(&mut self, mut buf: &[u8], keep: u64, chunk_size: u64) -> Result<()> {
        while !buf.is_empty() {
            if self.chunks.back().is_none_or(|s| s.len >= chunk_size) {
                self.chunks.push_back(Segment {
                    start: self.end,
                    len: 0,
                    file: tempfile::tempfile()?,
                });
            }
            let s = self.chunks.back_mut().unwrap();
            let n = (buf.len() as u64).min(chunk_size - s.len) as usize;
            s.file.seek(SeekFrom::Start(s.len))?;
            s.file.write_all(&buf[..n])?;
            self.end += n as u64;
            s.len += n as u64;
            buf = &buf[n..];
        }
        let first = self.end.saturating_sub(keep);
        while self
            .chunks
            .front()
            .is_some_and(|s| s.start + s.len <= first)
        {
            self.chunks.pop_front();
        }
        Ok(())
    }

    fn read_back(&mut self, back: usize, mut out: &mut [u8]) -> Result<()> {
        let invalid = || NzbError::Archive("Invalid RAR5 distance beyond available history".into());
        let mut pos = self.end.checked_sub(back as u64).ok_or_else(invalid)?;
        for s in &mut self.chunks {
            if pos >= s.start + s.len {
                continue;
            }
            let offset = pos.checked_sub(s.start).ok_or_else(invalid)?;
            let n = (out.len() as u64).min(s.len - offset) as usize;
            s.file.seek(SeekFrom::Start(offset))?;
            s.file.read_exact(&mut out[..n])?;
            pos += n as u64;
            out = &mut out[n..];
            if out.is_empty() {
                return Ok(());
            }
        }
        Err(invalid())
    }
}

impl Rar5StreamDecoder {
    // The decoder checks its flush watermark between symbols. Even a fast literal run
    // followed by a maximum length match fits in the reserved headroom.
    pub(super) fn reserve_window(&mut self, additional: usize, stream: bool) -> Result<()> {
        let len = self.window.len();
        let cap = self.window.capacity();
        let need = len.saturating_add(additional);
        let limit = if stream { MAX_WINDOW } else { usize::MAX };
        if need > limit {
            return Err(NzbError::Archive(
                "RAR5 pending filter output exceeds window limit".into(),
            ));
        }
        if need > cap {
            let want = need.max(cap.saturating_mul(2)).min(limit);
            self.window
                .try_reserve_exact(want - len)
                .map_err(|_| NzbError::Archive("Cannot allocate RAR5 window".into()))?;
        }
        Ok(())
    }

    #[inline]
    pub(super) fn copy_match(&mut self, dist: usize, length: usize, limit: usize) -> Result<()> {
        if dist <= self.window.len() {
            return copy_lz_match(&mut self.window, dist, length, limit);
        }
        self.copy_from_disk(dist, length, limit)
    }

    fn copy_from_disk(&mut self, dist: usize, length: usize, limit: usize) -> Result<()> {
        let start = self.window.len();
        let back = dist - start;
        if dist > self.dict_retain {
            return Err(NzbError::Archive("RAR5 distance exceeds dictionary".into()));
        }
        let n = back.min(length).min(limit.saturating_sub(start));
        self.window.resize(start + n, 0);
        self.history.read_back(back, &mut self.window[start..])?;
        if n < length && self.window.len() < limit {
            copy_lz_match(&mut self.window, dist, length - n, limit)?;
        }
        Ok(())
    }

    pub(super) fn trim_window_if_safe(&mut self) -> Result<()> {
        self.trim_to(RAM_HISTORY, SLACK)
    }

    fn trim_to(&mut self, memory: usize, max_slack: usize) -> Result<()> {
        let retain = self.dict_retain.min(memory);
        let slack = (retain / 2).max(RAR4_DICT_SIZE as usize).min(max_slack);
        let emitted = self.file_start + self.emitted_in_file.saturating_sub(self.window_discarded);
        // Pending filters use absolute file offsets. No un-emitted bytes may be discarded.
        if emitted > retain + slack {
            let drop_bytes = emitted - retain;
            if self.dict_retain > retain {
                let keep = ((self.dict_retain - retain) as u64).min(1u64 << 40);
                // RAR7 has 80 distance symbols and at most 40 bits of address space.
                let chunk_size = (keep / 64).max(32 * MIB as u64);
                self.history
                    .append(&self.window[..drop_bytes], keep, chunk_size)?;
            }
            self.window.drain(..drop_bytes);
            if drop_bytes <= self.file_start {
                self.file_start -= drop_bytes;
            } else {
                self.window_discarded += drop_bytes - self.file_start;
                self.file_start = 0;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rar5_large_header_small_payload_allocates_on_demand() {
        let mut dec = Rar5StreamDecoder::new(Some(usize::MAX), true, 1u64 << 35);
        assert_eq!(dec.window.capacity(), 0);
        let data = b"tiny file";
        dec.start_next_file(Some(data.len()), false, false, 1u64 << 35);
        dec.feed(&compress_rar5_stream(data));
        assert_eq!(dec.finish().unwrap(), data);
        assert!(dec.history.chunks.is_empty());
        assert!(dec.window.capacity() < MIB);
        assert!(dec.reserve_window(MAX_WINDOW, true).is_err());
    }

    #[test]
    fn rar5_spilled_solid_copy_crosses_seam_and_matches_overlapping_bytes() {
        let mut dec = Rar5StreamDecoder::new(None, false, 1u64 << 35);
        dec.window.extend_from_slice(b"abcdefghi");
        dec.emitted_in_file = 9;
        dec.trim_to(4, 1).unwrap();
        assert_eq!(dec.window, b"fghi");
        dec.start_next_file(Some(10), true, false, 1u64 << 35);
        dec.copy_match(6, 10, 14).unwrap();
        assert_eq!(dec.finish().unwrap(), b"defghidefg");
        dec.start_next_file(None, false, false, 1u64 << 35);
        assert!(dec.history.chunks.is_empty());
        assert!(dec.copy_match(6, 3, 3).is_err());
    }

    #[test]
    fn rar5_history_rotates_and_reads_across_segments() {
        let mut history = History::default();
        history.append(b"abcdefghijkl", 6, 4).unwrap();
        assert_eq!(history.chunks.len(), 2);
        let mut out = [0; 6];
        history.read_back(6, &mut out).unwrap();
        assert_eq!(&out, b"ghijkl");
        assert!(history.read_back(9, &mut out).is_err());
        history.append(b"mn", 6, 4).unwrap();
        history.read_back(6, &mut out).unwrap();
        assert_eq!(&out, b"ijklmn");
    }

    #[test]
    fn rar5_single_large_block_flushes_and_trims_in_place() {
        let payload: Vec<u8> = (0..13 * MIB).map(|i| i as u8).collect();
        let mut dec = Rar5StreamDecoder::new(Some(payload.len()), false, RAR4_DICT_SIZE);
        dec.feed(&compress_rar5_single_block(&payload, true, true));
        let mut done = 0;
        dec.finish_with(None, |chunk| {
            assert_eq!(chunk, &payload[done..done + chunk.len()]);
            assert!(chunk.len() <= FLUSH_STEP + 8192);
            done += chunk.len();
            Ok(())
        })
        .unwrap();
        assert_eq!(done, payload.len());
        assert!(dec.window.len() <= 8 * MIB);
        assert!(dec.history.chunks.is_empty());
    }
}
