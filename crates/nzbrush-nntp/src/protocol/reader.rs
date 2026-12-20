use super::{
    map_io_error, NntpError, NntpResult, StatusLine, DEFAULT_BODY_CAPACITY,
    DEFAULT_READ_BUF_CAPACITY, MAX_BODY_BYTES, MAX_LINE_BYTES,
};
use tokio::io::{AsyncRead, AsyncReadExt};

/// Minimum consumed offset and remaining-space watermark (64 KiB) before `fill_more` memmoves unread bytes.
const READ_BUF_COMPACT_THRESHOLD: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BodyScanState {
    /// At byte 0 of the body or immediately after `\n`.
    LineStart,
    /// Just consumed a leading `.` at `LineStart`.
    AfterDot,
    /// Just consumed `.\r` at `LineStart`.
    AfterDotCr,
    /// Inside a line (preceding byte was NOT `\n`).
    InLine,
}

/// High-throughput buffered NNTP line & RFC 3977 multiline reader resilient to arbitrary TCP chunking.
/// Uses a reusable 256 KiB read buffer and bulk-copy dot-unstuffing across chunk boundaries.
pub struct NntpStreamReader {
    buf: Vec<u8>,
    max_read: usize,
    pos: usize,
    filled: usize,
    bytes_consumed: u64,
}

impl Default for NntpStreamReader {
    fn default() -> Self {
        Self::new()
    }
}

impl NntpStreamReader {
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_READ_BUF_CAPACITY)
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self::with_read_limit(capacity, 0)
    }

    pub(crate) fn with_read_limit(capacity: usize, kib: usize) -> Self {
        let max_read = if kib == 0 {
            capacity
        } else {
            kib.min(1024) * 1024
        }
        .max(64);
        Self {
            max_read,
            buf: vec![0u8; max_read.max(capacity.min(MAX_LINE_BYTES))],
            pos: 0,
            filled: 0,
            bytes_consumed: 0,
        }
    }

    pub(crate) fn bytes_received(&self) -> u64 {
        self.bytes_consumed
            .saturating_add((self.filled - self.pos) as u64)
    }

    /// Total wire bytes consumed from the underlying reader so far.
    #[inline]
    pub fn bytes_consumed(&self) -> u64 {
        self.bytes_consumed
    }

    #[cfg(test)]
    pub(crate) fn buffer_capacity(&self) -> usize {
        self.buf.len()
    }

    #[cfg(test)]
    pub(crate) fn buffer_pos(&self) -> usize {
        self.pos
    }

    #[inline]
    fn consume(&mut self, amt: usize) {
        debug_assert!(self.pos + amt <= self.filled);
        self.pos += amt;
        self.bytes_consumed = self.bytes_consumed.saturating_add(amt as u64);
        if self.pos == self.filled {
            self.pos = 0;
            self.filled = 0;
        }
    }

    async fn fill_more<R: AsyncRead + Unpin>(&mut self, reader: &mut R) -> NntpResult<usize> {
        if self.pos == self.filled {
            self.pos = 0;
            self.filled = 0;
        } else if self.pos > 0
            && (self.filled == self.buf.len()
                || (self.pos >= READ_BUF_COMPACT_THRESHOLD
                    && self.buf.len() - self.filled < READ_BUF_COMPACT_THRESHOLD))
        {
            self.buf.copy_within(self.pos..self.filled, 0);
            self.filled -= self.pos;
            self.pos = 0;
        } else if self.pos == 0 && self.filled == self.buf.len() {
            let max_grow = MAX_LINE_BYTES + 2;
            if self.buf.len() < max_grow {
                let new_len = (self.buf.len() * 2).min(max_grow);
                self.buf.resize(new_len, 0);
            } else {
                return Err(NntpError::Protocol(format!(
                    "NNTP line exceeded {MAX_LINE_BYTES} bytes without CRLF"
                )));
            }
        }

        let end = self
            .buf
            .len()
            .min(self.filled.saturating_add(self.max_read));
        let n = reader
            .read(&mut self.buf[self.filled..end])
            .await
            .map_err(map_io_error)?;
        if n == 0 {
            return Err(NntpError::ConnectionClosed);
        }
        self.filled += n;
        Ok(n)
    }

    /// Read a single CRLF-terminated (or bare-LF fallback) line without trailing line ending.
    pub async fn read_line<R: AsyncRead + Unpin>(&mut self, reader: &mut R) -> NntpResult<Vec<u8>> {
        let mut searched = 0usize;
        loop {
            let avail = &self.buf[self.pos..self.filled];
            if let Some(rel_lf) = memchr::memchr(b'\n', &avail[searched..]) {
                let lf_pos = searched + rel_lf;
                let line_end = if lf_pos > 0 && avail[lf_pos - 1] == b'\r' {
                    lf_pos - 1
                } else {
                    lf_pos
                };
                if line_end > MAX_LINE_BYTES {
                    return Err(NntpError::Protocol(format!(
                        "NNTP line exceeded {MAX_LINE_BYTES} bytes without CRLF"
                    )));
                }
                let line = avail[..line_end].to_vec();
                self.consume(lf_pos + 1);
                return Ok(line);
            }
            searched = avail.len();
            if searched > MAX_LINE_BYTES {
                return Err(NntpError::Protocol(format!(
                    "NNTP line exceeded {MAX_LINE_BYTES} bytes without CRLF"
                )));
            }
            self.fill_more(reader).await?;
        }
    }

    async fn with_next_status_line<R, T, F>(
        &mut self,
        reader: &mut R,
        map_status: F,
    ) -> NntpResult<T>
    where
        R: AsyncRead + Unpin,
        F: FnOnce(u16, &[u8]) -> T,
    {
        let mut searched = 0usize;
        loop {
            let avail = &self.buf[self.pos..self.filled];
            if let Some(rel_lf) = memchr::memchr(b'\n', &avail[searched..]) {
                let lf_pos = searched + rel_lf;
                let line_end = if lf_pos > 0 && avail[lf_pos - 1] == b'\r' {
                    lf_pos - 1
                } else {
                    lf_pos
                };
                if line_end > MAX_LINE_BYTES {
                    return Err(NntpError::Protocol(format!(
                        "NNTP line exceeded {MAX_LINE_BYTES} bytes without CRLF"
                    )));
                }
                let trimmed = StatusLine::trim_crlf(&avail[..line_end]);
                let code = StatusLine::parse_code(trimmed)?;
                let out = map_status(code, &trimmed[3..]);
                self.consume(lf_pos + 1);
                return Ok(out);
            }
            searched = avail.len();
            if searched > MAX_LINE_BYTES {
                return Err(NntpError::Protocol(format!(
                    "NNTP line exceeded {MAX_LINE_BYTES} bytes without CRLF"
                )));
            }
            self.fill_more(reader).await?;
        }
    }

    /// Read a single NNTP status line (`NNN message\r\n`) without intermediate byte-vec allocation.
    pub async fn read_status<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> NntpResult<StatusLine> {
        self.with_next_status_line(reader, |code, rest| StatusLine {
            code,
            message: String::from_utf8_lossy(rest).trim().to_string(),
        })
        .await
    }

    /// Read a single NNTP status line and return only its 3-digit status code with zero heap
    /// allocation on valid status lines.
    pub async fn read_status_code<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> NntpResult<u16> {
        self.with_next_status_line(reader, |code, _rest| code).await
    }

    /// Zero-allocation fast path for expected status codes (e.g. `222`/`430`), allocating
    /// [`StatusLine::message`] only when the server returns an unexpected status code so error
    /// keyword classification remains intact.
    pub(crate) async fn read_fast_status<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
        fast_codes: &[u16],
    ) -> NntpResult<Result<u16, StatusLine>> {
        self.with_next_status_line(reader, |code, rest| {
            if fast_codes.contains(&code) {
                Ok(code)
            } else {
                Err(StatusLine {
                    code,
                    message: String::from_utf8_lossy(rest).trim().to_string(),
                })
            }
        })
        .await
    }

    /// Non-consumingly peek the upcoming RFC 3977 multiline body's `=ybegin` (and optional
    /// `=ypart`) header lines — skipping bounded leading preamble lines (blank lines or comments)
    /// just like `YencStreamDecoder` — to determine the exact decoded payload byte length before
    /// allocating a payload buffer or reserving a [`nzbrush_core::storage::DecodeMemoryPermit`].
    ///
    /// Protocol-safe on pipelined NNTP sockets: never modifies `bytes_consumed` or consumes any
    /// unread body bytes, always stops immediately at the RFC 3977 `.\r\n` / `.\n` terminator,
    /// and never reads into a subsequent pipelined response.
    pub async fn peek_yenc_payload_len_hint<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> NntpResult<Option<usize>> {
        const MAX_PREAMBLE_LINES: usize = 32;
        const MAX_PREAMBLE_BYTES: usize = 8 * 1024;
        const MAX_YPART_SCAN_BYTES: usize = 1024;

        if self.pos == self.filled {
            self.fill_more(reader).await?;
        }

        let mut scan_rel = 0usize;
        let mut lines_scanned = 0usize;
        let (ybegin_size, has_part, after_ybegin_rel) = loop {
            let lf_rel = loop {
                let avail = &self.buf[self.pos..self.filled];
                if let Some(rel) = memchr::memchr(b'\n', &avail[scan_rel..]) {
                    break scan_rel + rel;
                }
                if avail.len() >= MAX_PREAMBLE_BYTES {
                    return Ok(None);
                }
                self.fill_more(reader).await?;
            };

            let Some(line) =
                trim_cr_and_unstuff_body_line(&self.buf[self.pos + scan_rel..self.pos + lf_rel])
            else {
                return Ok(None);
            };
            scan_rel = lf_rel + 1;
            lines_scanned += 1;

            if let Some(ybegin_rest) = line.strip_prefix(b"=ybegin ") {
                let kv_part = split_ybegin_kv_before_name(ybegin_rest);
                let mut ybegin_size: Option<u64> = None;
                let mut has_part = false;
                for tok in kv_part.split(|&b| b == b' ' || b == b'\t') {
                    if tok.is_empty() {
                        continue;
                    }
                    if let Some(v) = tok.strip_prefix(b"size=") {
                        ybegin_size = parse_ascii_u64_hint(v);
                    } else if tok.starts_with(b"part=") {
                        has_part = true;
                    }
                }
                break (ybegin_size, has_part, scan_rel);
            }

            if lines_scanned >= MAX_PREAMBLE_LINES || scan_rel >= MAX_PREAMBLE_BYTES {
                return Ok(None);
            }
        };

        if !has_part {
            return Ok(ybegin_size.map(|sz| sz.min(MAX_BODY_BYTES as u64) as usize));
        }

        let lf2_rel = loop {
            let avail = &self.buf[self.pos..self.filled];
            if let Some(rel) = memchr::memchr(b'\n', &avail[after_ybegin_rel..]) {
                break after_ybegin_rel + rel;
            }
            if avail.len() >= after_ybegin_rel.saturating_add(MAX_YPART_SCAN_BYTES) {
                return Ok(ybegin_size
                    .filter(|&sz| sz > 0)
                    .map(|sz| sz.min(MAX_BODY_BYTES as u64) as usize));
            }
            self.fill_more(reader).await?;
        };

        if let Some(line2) = trim_cr_and_unstuff_body_line(
            &self.buf[self.pos + after_ybegin_rel..self.pos + lf2_rel],
        ) {
            if let Some(ypart_rest) = line2.strip_prefix(b"=ypart ") {
                let mut begin: Option<u64> = None;
                let mut end: Option<u64> = None;
                for tok in ypart_rest.split(|&b| b == b' ' || b == b'\t') {
                    if let Some(v) = tok.strip_prefix(b"begin=") {
                        begin = parse_ascii_u64_hint(v);
                    } else if let Some(v) = tok.strip_prefix(b"end=") {
                        end = parse_ascii_u64_hint(v);
                    }
                }
                if let (Some(b), Some(e)) = (begin, end) {
                    if b >= 1 && e >= b {
                        let part_len =
                            (e - b).saturating_add(1).min(MAX_BODY_BYTES as u64) as usize;
                        return Ok(Some(part_len));
                    }
                }
            }
        }

        Ok(ybegin_size
            .filter(|&sz| sz > 0)
            .map(|sz| sz.min(MAX_BODY_BYTES as u64) as usize))
    }

    /// Read an RFC 3977 dot-stuffed multiline response body until the terminating `.\r\n` (or `.\n` fallback).
    /// Returns the complete unstuffed body (with original line endings preserved).
    /// If EOF occurs before the terminator, returns `Err(NntpError::ConnectionClosed)` and discards partial data.
    pub async fn read_multiline_body<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> NntpResult<Vec<u8>> {
        self.read_multiline_body_with_hint(reader, 0).await
    }

    /// Same as `read_multiline_body`, pre-sizing the output buffer using `expected_bytes` when non-zero.
    pub async fn read_multiline_body_with_hint<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
        expected_bytes: usize,
    ) -> NntpResult<Vec<u8>> {
        let initial_cap = if expected_bytes > 0 {
            expected_bytes
                .saturating_add(expected_bytes / 16)
                .saturating_add(4096)
                .min(MAX_BODY_BYTES)
        } else {
            DEFAULT_BODY_CAPACITY
        };
        let mut out = nzbrush_core::storage::acquire_article_buf(initial_cap);
        self.read_multiline_body_into(reader, |chunk| out.extend_from_slice(chunk))
            .await?;
        Ok(out)
    }

    /// Read an RFC 3977 dot-stuffed multiline response and incrementally yEnc-decode directly
    /// from the socket read buffer without allocating or copying an intermediate body buffer.
    /// Returns `(unstuffed_body_bytes, yenc_decode_result)`. Always drains to the `.\r\n`
    /// terminator so the NNTP connection remains synchronized even on yEnc integrity errors.
    pub async fn read_multiline_yenc_with_hint<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
        expected_bytes: usize,
    ) -> NntpResult<(
        usize,
        nzbrush_core::error::Result<nzbrush_core::yenc::YencFrame>,
    )> {
        let mut dec = nzbrush_core::yenc::YencStreamDecoder::new(expected_bytes);
        let unstuffed_len = self
            .read_multiline_body_into(reader, |chunk| dec.feed(chunk))
            .await?;
        Ok((unstuffed_len, dec.finish()))
    }

    async fn read_multiline_body_into<R, F>(
        &mut self,
        reader: &mut R,
        mut on_chunk: F,
    ) -> NntpResult<usize>
    where
        R: AsyncRead + Unpin,
        F: FnMut(&[u8]),
    {
        let mut total_len = 0usize;
        let mut state = BodyScanState::LineStart;

        loop {
            if self.pos == self.filled {
                self.fill_more(reader).await?;
            }

            let avail = &self.buf[self.pos..self.filled];
            debug_assert!(!avail.is_empty());

            match state {
                BodyScanState::LineStart => {
                    if avail[0] == b'.' {
                        self.consume(1);
                        state = BodyScanState::AfterDot;
                    } else {
                        state = BodyScanState::InLine;
                    }
                }
                BodyScanState::AfterDot => match avail[0] {
                    b'\r' => {
                        self.consume(1);
                        state = BodyScanState::AfterDotCr;
                    }
                    b'\n' => {
                        // Bare-LF terminator (`.\n`)
                        self.consume(1);
                        return Ok(total_len);
                    }
                    b'.' => {
                        // RFC 3977 §3.1.1: leading `..` is unstuffed to single `.`
                        if total_len + 1 > MAX_BODY_BYTES {
                            return Err(NntpError::Protocol(format!(
                                "NNTP multiline body exceeded {MAX_BODY_BYTES} bytes"
                            )));
                        }
                        on_chunk(b".");
                        total_len += 1;
                        self.consume(1);
                        state = BodyScanState::InLine;
                    }
                    _ => {
                        // Single dot followed by non-CRLF/non-dot (tolerant handling)
                        if total_len + 1 > MAX_BODY_BYTES {
                            return Err(NntpError::Protocol(format!(
                                "NNTP multiline body exceeded {MAX_BODY_BYTES} bytes"
                            )));
                        }
                        on_chunk(b".");
                        total_len += 1;
                        state = BodyScanState::InLine;
                    }
                },
                BodyScanState::AfterDotCr => {
                    if avail[0] == b'\n' {
                        // Standard RFC 3977 terminator (`.\r\n`)
                        self.consume(1);
                        return Ok(total_len);
                    } else {
                        if total_len + 2 > MAX_BODY_BYTES {
                            return Err(NntpError::Protocol(format!(
                                "NNTP multiline body exceeded {MAX_BODY_BYTES} bytes"
                            )));
                        }
                        on_chunk(b".\r");
                        total_len += 2;
                        state = BodyScanState::InLine;
                    }
                }
                BodyScanState::InLine => {
                    // Scan directly for `\n.` (SIMD-accelerated on aarch64) to avoid restarting on
                    // every interior `.` byte in binary yEnc payloads.
                    // Because `state == InLine`, the byte before `avail[0]` was not `\n`.
                    if let Some(dot_idx) = find_lf_dot(avail) {
                        if total_len + dot_idx > MAX_BODY_BYTES {
                            return Err(NntpError::Protocol(format!(
                                "NNTP multiline body exceeded {MAX_BODY_BYTES} bytes"
                            )));
                        }
                        on_chunk(&avail[..dot_idx]);
                        total_len += dot_idx;
                        self.consume(dot_idx + 1);
                        state = BodyScanState::AfterDot;
                    } else {
                        let len = avail.len();
                        if total_len + len > MAX_BODY_BYTES {
                            return Err(NntpError::Protocol(format!(
                                "NNTP multiline body exceeded {MAX_BODY_BYTES} bytes"
                            )));
                        }
                        let ends_with_lf = avail[len - 1] == b'\n';
                        on_chunk(avail);
                        total_len += len;
                        self.consume(len);
                        if ends_with_lf {
                            state = BodyScanState::LineStart;
                        }
                    }
                }
            }
        }
    }
}

#[inline]
fn trim_cr_and_unstuff_body_line(raw_no_lf: &[u8]) -> Option<&[u8]> {
    let trimmed = raw_no_lf.strip_suffix(b"\r").unwrap_or(raw_no_lf);
    if trimmed == b"." {
        return None;
    }
    if trimmed.starts_with(b"..") {
        Some(&trimmed[1..])
    } else {
        Some(trimmed)
    }
}

#[inline]
fn split_ybegin_kv_before_name(rest: &[u8]) -> &[u8] {
    if rest.starts_with(b"name=") {
        return &[];
    }
    if rest.len() >= 6 {
        for i in 0..=rest.len() - 6 {
            if (rest[i] == b' ' || rest[i] == b'\t') && &rest[i + 1..i + 6] == b"name=" {
                return &rest[..i];
            }
        }
    }
    rest
}

#[inline]
fn parse_ascii_u64_hint(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    let mut val = 0u64;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(val)
}

/// Apply RFC 3977 dot-stuffing and terminating `.\r\n` to raw article bytes (used by mock servers & tests).
pub fn dot_stuff_body(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 64);
    for line in raw.split(|&b| b == b'\n') {
        let clean = line.strip_suffix(b"\r").unwrap_or(line);
        if clean.starts_with(b".") {
            out.push(b'.');
        }
        out.extend_from_slice(clean);
        out.extend_from_slice(b"\r\n");
    }
    // Remove extra blank line if input ended with \r\n or \n
    if raw.ends_with(b"\n") && out.ends_with(b"\r\n\r\n") {
        out.truncate(out.len() - 2);
    }
    out.extend_from_slice(b".\r\n");
    out
}

/// Find the earliest `dot_idx >= 1` such that `avail[dot_idx - 1] == b'\n'` and
/// `avail[dot_idx] == b'.'`.
#[inline]
pub(super) fn find_lf_dot(avail: &[u8]) -> Option<usize> {
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    if nzbrush_core::simd::neon() {
        // SAFETY: NEON support verified via the shared SIMD dispatch.
        return unsafe { find_lf_dot_neon(avail) };
    }
    // memmem dispatches to the platform vector backend (including SSE2/AVX2).
    static NEEDLE: std::sync::OnceLock<memchr::memmem::Finder<'static>> =
        std::sync::OnceLock::new();
    NEEDLE
        .get_or_init(|| memchr::memmem::Finder::new(b"\n."))
        .find(avail)
        .map(|i| i + 1)
}

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[target_feature(enable = "neon")]
unsafe fn find_lf_dot_neon(avail: &[u8]) -> Option<usize> {
    use std::arch::aarch64::*;

    let len = avail.len();
    if len < 2 {
        return None;
    }

    let ptr = avail.as_ptr();
    let v_lf = vdupq_n_u8(b'\n');
    let v_dot = vdupq_n_u8(b'.');

    // SAFETY: len >= 2 so ptr[0] is valid; all SIMD loads below stay within `len`.
    unsafe {
        // Keep `last_cur` so `last_cur[15] == avail[i - 1]` across vector iterations.
        let mut last_cur = vdupq_n_u8(*ptr);
        let mut i = 1usize;

        // 32-byte (2x NEON) unrolled scan.
        while i + 32 <= len {
            let cur0 = vld1q_u8(ptr.add(i));
            let prev0 = vextq_u8::<15>(last_cur, cur0);
            let cur1 = vld1q_u8(ptr.add(i + 16));
            let prev1 = vextq_u8::<15>(cur0, cur1);

            let hit0 = vandq_u8(vceqq_u8(cur0, v_dot), vceqq_u8(prev0, v_lf));
            let hit1 = vandq_u8(vceqq_u8(cur1, v_dot), vceqq_u8(prev1, v_lf));

            if vmaxvq_u8(vorrq_u8(hit0, hit1)) != 0 {
                let mask0: u64 = vget_lane_u64(
                    vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit0), 4)),
                    0,
                );
                if mask0 != 0 {
                    return Some(i + (mask0.trailing_zeros() / 4) as usize);
                }
                let mask1: u64 = vget_lane_u64(
                    vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit1), 4)),
                    0,
                );
                return Some(i + 16 + (mask1.trailing_zeros() / 4) as usize);
            }

            last_cur = cur1;
            i += 32;
        }

        // 16-byte NEON tail.
        if i + 16 <= len {
            let cur0 = vld1q_u8(ptr.add(i));
            let prev0 = vextq_u8::<15>(last_cur, cur0);
            let hit0 = vandq_u8(vceqq_u8(cur0, v_dot), vceqq_u8(prev0, v_lf));
            if vmaxvq_u8(hit0) != 0 {
                let mask0: u64 = vget_lane_u64(
                    vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit0), 4)),
                    0,
                );
                return Some(i + (mask0.trailing_zeros() / 4) as usize);
            }
            i += 16;
        }

        // Scalar tail.
        while i < len {
            if *ptr.add(i) == b'.' && *ptr.add(i - 1) == b'\n' {
                return Some(i);
            }
            i += 1;
        }
    }

    None
}

#[cfg(test)]
pub(super) fn find_lf_dot_scalar(avail: &[u8]) -> Option<usize> {
    avail.windows(2).position(|s| s == b"\n.").map(|i| i + 1)
}

#[tokio::test]
async fn small_read_cap_preserves_long_lines() {
    let mut r = NntpStreamReader::with_read_limit(65536, 1);
    let bytes = [vec![65u8; 4096], b"\r\n".to_vec()].concat();
    let mut src = bytes.as_slice();
    assert_eq!(r.fill_more(&mut src).await.unwrap(), 1024);
    assert_eq!(r.read_line(&mut src).await.unwrap().len(), 4096);
}
