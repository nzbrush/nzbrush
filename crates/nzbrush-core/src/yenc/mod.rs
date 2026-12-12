use crate::error::{NzbError, Result};

/// Decoded yEnc frame.
#[derive(Debug, Clone)]
pub struct YencFrame {
    /// Filename declared in `=ybegin name=...` (lossy UTF-8 for display).
    pub name: String,
    /// Raw filename bytes from `=ybegin name=...`.
    pub raw_name: Vec<u8>,
    /// Total file size declared in `=ybegin size=...`.
    pub total_size: u64,
    /// Part number if multipart (`=ybegin part=...`).
    pub part: Option<u32>,
    /// Total parts if specified (`=ybegin total=...`).
    pub total_parts: Option<u32>,
    /// 0-based byte offset into the output file (converted from 1-based inclusive `=ypart begin`).
    pub offset: u64,
    /// Expected length of this part (from `=ypart end - begin + 1` or `=yend size`).
    pub expected_len: u64,
    /// Decoded payload bytes.
    pub data: Vec<u8>,
    /// Actual CRC32 of `data`.
    pub actual_crc32: u32,
    /// Declared `pcrc32` (for multipart) or `crc32` (for single-part) from `=yend`.
    pub declared_part_crc32: Option<u32>,
    /// Declared whole-file `crc32` from `=yend` (for single-part or final part).
    pub declared_file_crc32: Option<u32>,
    /// Warnings for non-fatal metadata quirks.
    pub warnings: Vec<String>,
}

/// Maximum allowed byte length of a yEnc control line (`=ybegin`, `=ypart`, `=yend`).
/// Both one-shot and streaming decoders reject longer control lines instead of truncating them,
/// so declared trailer CRC fields can never be silently dropped.
const MAX_YENC_CONTROL_LINE: usize = 64 * 1024;

/// Decode a yEnc-encoded article body (already dot-unstuffed from NNTP).
/// Operates strictly on bytes to remain safe for arbitrary binary data and non-UTF8 filenames.
pub fn decode_yenc(raw: &[u8]) -> Result<YencFrame> {
    let mut pos = 0usize;
    let mut warnings = Vec::new();

    // Locate `=ybegin `
    let begin_line = loop {
        match next_line(raw, &mut pos) {
            Some(line) if line.starts_with(b"=ybegin ") => break line,
            Some(_) => continue,
            None => return Err(NzbError::Integrity("Missing =ybegin header".into())),
        }
    };
    if begin_line.len() > MAX_YENC_CONTROL_LINE {
        return Err(NzbError::Integrity(
            "yEnc =ybegin header exceeds maximum line length".into(),
        ));
    }

    let (part, total_parts, total_size, raw_name) = parse_ybegin(begin_line)?;

    // Optional `=ypart ` for multipart articles
    let mut offset: u64 = 0;
    let mut ypart_len: Option<u64> = None;
    if part.is_some() {
        let Some(next) = next_line(raw, &mut pos) else {
            return Err(NzbError::Integrity(
                "Truncated yEnc stream after =ybegin".into(),
            ));
        };
        if !next.starts_with(b"=ypart ") {
            return Err(NzbError::Integrity(
                "Multipart =ybegin missing =ypart header".into(),
            ));
        }
        if next.len() > MAX_YENC_CONTROL_LINE {
            return Err(NzbError::Integrity(
                "yEnc =ypart header exceeds maximum line length".into(),
            ));
        }
        let (begin_1based, end_1based) = parse_ypart(next)?;
        if begin_1based == 0 || end_1based < begin_1based {
            return Err(NzbError::Integrity(format!(
                "Invalid =ypart range begin={begin_1based} end={end_1based}"
            )));
        }
        let Some(plen) = (end_1based - begin_1based).checked_add(1) else {
            return Err(NzbError::Integrity(format!(
                "=ypart range length overflow begin={begin_1based} end={end_1based}"
            )));
        };
        let zero_based_off = begin_1based - 1;
        if usize::try_from(plen).is_err() || zero_based_off.checked_add(plen).is_none() {
            return Err(NzbError::Integrity(format!(
                "=ypart range exceeds addressable bounds begin={begin_1based} end={end_1based}"
            )));
        }
        if end_1based > total_size {
            warnings.push(format!(
                "=ypart end ({end_1based}) exceeds =ybegin size hint ({total_size})"
            ));
        }
        offset = zero_based_off;
        ypart_len = Some(plen);
    }

    if pos > raw.len() {
        return Err(NzbError::Integrity(
            "Truncated yEnc article: missing =yend trailer".into(),
        ));
    }

    let expected_len = ypart_len.unwrap_or(total_size);
    // Decoded payload cannot exceed raw input length; reserve +32 bytes of slack for 2x NEON stores.
    let initial_cap = expected_len.min(raw.len() as u64).min(32 * 1024 * 1024) as usize;
    let mut data = crate::storage::acquire_article_buf(initial_cap.saturating_add(32));

    let body = &raw[pos..];
    let (end_line, actual_crc32) = decode_yenc_body_fast(body, &mut data)?;
    let end_line = end_line.ok_or_else(|| {
        NzbError::Integrity("Truncated yEnc article: missing =yend trailer".into())
    })?;
    if end_line.len() > MAX_YENC_CONTROL_LINE {
        return Err(NzbError::Integrity(
            "yEnc =yend trailer exceeds maximum line length".into(),
        ));
    }

    let (yend_size, yend_part, pcrc32, crc32) = parse_yend(end_line)?;

    match (part, yend_part) {
        (Some(bp), Some(ep)) if bp != ep => {
            return Err(NzbError::Integrity(format!(
                "yEnc part number mismatch: =ybegin part={bp} vs =yend part={ep}"
            )));
        }
        (None, Some(ep)) if ep != 1 => {
            return Err(NzbError::Integrity("=ybegin/=yend part mismatch".into()));
        }
        _ => {}
    }

    let actual_len = data.len() as u64;
    if actual_len != yend_size {
        return Err(NzbError::Integrity(format!(
            "yEnc decoded length ({actual_len}) != =yend size ({yend_size})"
        )));
    }

    if let Some(plen) = ypart_len {
        if actual_len != plen {
            return Err(NzbError::Integrity(format!(
                "yEnc decoded length ({actual_len}) != =ypart range length ({plen})"
            )));
        }
    } else if actual_len != total_size {
        return Err(NzbError::Integrity(format!(
            "Single-part yEnc decoded length ({actual_len}) != =ybegin size ({total_size})"
        )));
    }

    let declared_part_crc32 = if part.is_some() {
        pcrc32
    } else {
        crc32.or(pcrc32)
    };
    if let Some(expected_crc) = declared_part_crc32 {
        if actual_crc32 != expected_crc {
            return Err(NzbError::Integrity(format!(
                "yEnc CRC32 mismatch: expected {expected_crc:08x}, got {actual_crc32:08x}"
            )));
        }
    } else {
        warnings.push("Missing CRC32/pCRC32 in =yend trailer".into());
    }

    let name = String::from_utf8_lossy(&raw_name).into_owned();

    Ok(YencFrame {
        name,
        raw_name,
        total_size,
        part,
        total_parts,
        offset,
        expected_len,
        data,
        actual_crc32,
        declared_part_crc32,
        declared_file_crc32: crc32,
        warnings,
    })
}

#[inline]
fn next_line<'a>(raw: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    if *pos > raw.len() {
        return None;
    }
    let rem = &raw[*pos..];
    match memchr::memchr(b'\n', rem) {
        Some(nl) => {
            let line = rem[..nl].strip_suffix(b"\r").unwrap_or(&rem[..nl]);
            *pos += nl + 1;
            Some(line)
        }
        None => {
            let line = rem.strip_suffix(b"\r").unwrap_or(rem);
            *pos = raw.len() + 1;
            Some(line)
        }
    }
}

#[inline]
fn extract_line_at(body: &[u8], start: usize) -> &[u8] {
    let rem = &body[start..];
    match memchr::memchr(b'\n', rem) {
        Some(nl) => rem[..nl].strip_suffix(b"\r").unwrap_or(&rem[..nl]),
        None => rem.strip_suffix(b"\r").unwrap_or(rem),
    }
}

/// Hash newly decoded output incrementally in 32 KiB chunks on scalar/SWAR paths.
#[allow(dead_code)]
const FUSED_CRC_CHUNK_BYTES: usize = 32 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BodyPrefixStop {
    /// Consumed `n` bytes from the input slice with clean boundary state.
    Consumed(usize),
    /// Found `=yend ` starting at byte offset `pos` in the input slice.
    FoundYend(usize),
}

#[cfg(any(
    all(target_arch = "aarch64", target_endian = "little"),
    target_arch = "x86_64"
))]
const COMPACT_SHUFFLE: [[u8; 8]; 256] = {
    let mut table = [[0u8; 8]; 256];
    let mut mask = 0usize;
    while mask < 256 {
        let mut out_idx = 0usize;
        let mut bit = 0usize;
        while bit < 8 {
            if (mask & (1 << bit)) == 0 {
                table[mask][out_idx] = bit as u8;
                out_idx += 1;
            }
            bit += 1;
        }
        mask += 1;
    }
    table
};

/// Number of kept bytes (8 - popcount(mask)) for each 8-bit skip mask.
/// Avoids scalar-to-SIMD popcount round-trips on AArch64.
#[cfg(any(
    all(target_arch = "aarch64", target_endian = "little"),
    target_arch = "x86_64"
))]
const KEEP_COUNT: [u8; 256] = {
    let mut table = [0u8; 256];
    let mut mask = 0usize;
    while mask < 256 {
        table[mask] = (8 - (mask as u8).count_ones()) as u8;
        mask += 1;
    }
    table
};

#[inline]
fn decode_yenc_body_fast<'a>(body: &'a [u8], out: &mut Vec<u8>) -> Result<(Option<&'a [u8]>, u32)> {
    let start_out_len = out.len();
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    if crate::simd::neon() {
        // SAFETY: NEON availability checked via the shared SIMD dispatch.
        let stop = unsafe { decode_yenc_body_simd(body, body.len(), true, out) }?;
        let end_line = match stop {
            BodyPrefixStop::FoundYend(pos) => Some(extract_line_at(body, pos)),
            BodyPrefixStop::Consumed(i) => decode_yenc_body_scalar_tail(body, i, out)?,
        };
        return Ok((end_line, crc32fast::hash(&out[start_out_len..])));
    }
    #[cfg(target_arch = "x86_64")]
    if crate::simd::x86_avx512_vbmi2() {
        // SAFETY: AVX-512 F/BW/VL + VBMI2 availability checked via the shared SIMD dispatch.
        let stop = unsafe { decode_yenc_body_vbmi2(body, body.len(), true, out) }?;
        let end_line = match stop {
            BodyPrefixStop::FoundYend(pos) => Some(extract_line_at(body, pos)),
            BodyPrefixStop::Consumed(i) => decode_yenc_body_scalar_tail(body, i, out)?,
        };
        return Ok((end_line, crc32fast::hash(&out[start_out_len..])));
    }
    #[cfg(target_arch = "x86_64")]
    if crate::simd::x86_avx2() {
        // SAFETY: AVX2 availability checked via the shared SIMD dispatch.
        let stop = unsafe { decode_yenc_body_avx2(body, body.len(), true, out) }?;
        let end_line = match stop {
            BodyPrefixStop::FoundYend(pos) => Some(extract_line_at(body, pos)),
            BodyPrefixStop::Consumed(i) => decode_yenc_body_scalar_tail(body, i, out)?,
        };
        return Ok((end_line, crc32fast::hash(&out[start_out_len..])));
    }
    #[cfg(target_arch = "x86_64")]
    if crate::simd::x86_ssse3() {
        // SAFETY: SSSE3 availability checked via the shared SIMD dispatch.
        let stop = unsafe { decode_yenc_body_simd(body, body.len(), true, out) }?;
        let end_line = match stop {
            BodyPrefixStop::FoundYend(pos) => Some(extract_line_at(body, pos)),
            BodyPrefixStop::Consumed(i) => decode_yenc_body_scalar_tail(body, i, out)?,
        };
        return Ok((end_line, crc32fast::hash(&out[start_out_len..])));
    }
    decode_yenc_body_swar(body, out)
}

#[inline]
fn decode_yenc_body_prefix(
    body: &[u8],
    safe_limit: usize,
    at_body_start: bool,
    out: &mut Vec<u8>,
) -> Result<BodyPrefixStop> {
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    if crate::simd::neon() {
        // SAFETY: NEON availability checked via the shared SIMD dispatch.
        return unsafe { decode_yenc_body_simd(body, safe_limit, at_body_start, out) };
    }
    #[cfg(target_arch = "x86_64")]
    if crate::simd::x86_avx512_vbmi2() {
        // SAFETY: AVX-512 F/BW/VL + VBMI2 availability checked via the shared SIMD dispatch.
        return unsafe { decode_yenc_body_vbmi2(body, safe_limit, at_body_start, out) };
    }
    #[cfg(target_arch = "x86_64")]
    if crate::simd::x86_avx2() {
        // SAFETY: AVX2 availability checked via the shared SIMD dispatch.
        return unsafe { decode_yenc_body_avx2(body, safe_limit, at_body_start, out) };
    }
    #[cfg(target_arch = "x86_64")]
    if crate::simd::x86_ssse3() {
        // SAFETY: SSSE3 availability checked via the shared SIMD dispatch.
        return unsafe { decode_yenc_body_simd(body, safe_limit, at_body_start, out) };
    }
    decode_yenc_body_swar_prefix(body, safe_limit, at_body_start, out)
}

/// Exact scalar decoding of `body[*i..chunk_end]` for the rare SIMD chunks containing
/// control bytes, doubled escapes or escapes/CRs on the chunk boundary.
///
/// Returns `Some` once decoding finished (`=yend` reached or a fatal error).
///
/// # Safety
/// `out` must have capacity for `*out_len + (chunk_end - *i)` bytes (every consumed byte emits
/// at most one), with `out[..*out_len]` initialized, and `chunk_end <= body.len()`.
#[cfg(any(
    all(target_arch = "aarch64", target_endian = "little"),
    target_arch = "x86_64"
))]
#[inline(always)]
unsafe fn decode_chunk_exact(
    body: &[u8],
    i: &mut usize,
    chunk_end: usize,
    out: &mut Vec<u8>,
    out_len: &mut usize,
) -> Option<Result<BodyPrefixStop>> {
    let body_len = body.len();
    let src_ptr = body.as_ptr();
    let dst_ptr = out.as_mut_ptr();
    let dangling = || {
        Some(Err(NzbError::Integrity(
            "Dangling yEnc escape character '=' at end of line".into(),
        )))
    };
    // SAFETY: indices are bounds-checked against `body_len`; writes stay within the
    // capacity guaranteed by the caller.
    unsafe {
        while *i < chunk_end {
            match *src_ptr.add(*i) {
                b'=' => {
                    if *i + 1 >= body_len {
                        out.set_len(*out_len);
                        return dangling();
                    }
                    let next = *src_ptr.add(*i + 1);
                    if next == b'\n'
                        || (next == b'\r' && (*i + 2 >= body_len || *src_ptr.add(*i + 2) == b'\n'))
                    {
                        out.set_len(*out_len);
                        return dangling();
                    }
                    *dst_ptr.add(*out_len) = next.wrapping_sub(106);
                    *out_len += 1;
                    *i += 2;
                }
                b'\r' => {
                    if *i + 1 < body_len && *src_ptr.add(*i + 1) == b'\n' {
                        *i += 2;
                        if body[*i..].starts_with(b"=yend ") {
                            out.set_len(*out_len);
                            return Some(Ok(BodyPrefixStop::FoundYend(*i)));
                        }
                    } else if *i + 1 >= body_len {
                        *i += 1;
                    } else {
                        *dst_ptr.add(*out_len) = b'\r'.wrapping_sub(42);
                        *out_len += 1;
                        *i += 1;
                    }
                }
                b'\n' => {
                    *i += 1;
                    if body[*i..].starts_with(b"=yend ") {
                        out.set_len(*out_len);
                        return Some(Ok(BodyPrefixStop::FoundYend(*i)));
                    }
                }
                b => {
                    *dst_ptr.add(*out_len) = b.wrapping_sub(42);
                    *out_len += 1;
                    *i += 1;
                }
            }
        }
    }
    None
}

/// Mask of chunk lanes that need [`decode_chunk_exact`] (bit `k` = byte `k`, `top` = last lane):
/// `=`/CR on the last lane, `==`, `=` before CR/LF, bare CR, and LF followed by `=`.
#[cfg(any(
    all(target_arch = "aarch64", target_endian = "little"),
    target_arch = "x86_64"
))]
#[inline(always)]
fn chunk_needs_exact<T>(eq: T, cr: T, lf: T, top: T) -> bool
where
    T: Copy
        + PartialEq
        + Default
        + std::ops::BitAnd<Output = T>
        + std::ops::BitOr<Output = T>
        + std::ops::Not<Output = T>
        + std::ops::Shl<u32, Output = T>
        + std::ops::Shr<u32, Output = T>,
{
    let bits = ((eq | cr) & top)
        | (eq & (eq << 1))
        | ((eq << 1) & (cr | lf))
        | (cr & !(lf >> 1))
        | ((lf << 1) & eq);
    bits != T::default()
}

/// AVX2 variant of [`decode_yenc_body_simd`]: 32 input bytes per step.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn decode_yenc_body_avx2(
    body: &[u8],
    safe_limit: usize,
    at_body_start: bool,
    out: &mut Vec<u8>,
) -> Result<BodyPrefixStop> {
    use std::arch::x86_64::*;
    if at_body_start && body.starts_with(b"=yend ") {
        return Ok(BodyPrefixStop::FoundYend(0));
    }
    let body_len = body.len();
    let src_ptr = body.as_ptr();
    let mut out_len = out.len();
    let mut i = 0usize;
    while i + 32 <= safe_limit {
        if out.capacity() - out_len < 32 {
            // SAFETY: out[..out_len] is initialized.
            unsafe { out.set_len(out_len) };
            out.reserve((body_len - i).max(64));
        }
        // SAFETY: i + 32 <= safe_limit <= body_len and out has >= 32 spare bytes of capacity.
        unsafe {
            let v = _mm256_loadu_si256(src_ptr.add(i).cast());
            let eq_v = _mm256_cmpeq_epi8(v, _mm256_set1_epi8(b'=' as i8));
            let eq = _mm256_movemask_epi8(eq_v) as u32;
            let cr = _mm256_movemask_epi8(_mm256_cmpeq_epi8(v, _mm256_set1_epi8(13))) as u32;
            let lf = _mm256_movemask_epi8(_mm256_cmpeq_epi8(v, _mm256_set1_epi8(10))) as u32;
            let boundary_lf_eq = lf >> 31 != 0 && i + 32 < body_len && *src_ptr.add(i + 32) == b'=';
            if !chunk_needs_exact(eq, cr, lf, 1u32 << 31) && !boundary_lf_eq {
                // Shift the '=' mask up one byte across the 128-bit lanes: bytes after '=' get -64.
                let eq_prev =
                    _mm256_alignr_epi8::<15>(eq_v, _mm256_permute2x128_si256::<0x08>(eq_v, eq_v));
                let escaped = _mm256_and_si256(eq_prev, _mm256_set1_epi8(64));
                let decoded = _mm256_sub_epi8(_mm256_sub_epi8(v, _mm256_set1_epi8(42)), escaped);
                let skip = eq | cr | lf;
                let mut dst = out.as_mut_ptr().add(out_len);
                for (half, h) in [
                    _mm256_castsi256_si128(decoded),
                    _mm256_extracti128_si256::<1>(decoded),
                ]
                .into_iter()
                .enumerate()
                {
                    let m0 = ((skip >> (16 * half)) & 0xFF) as usize;
                    let m1 = ((skip >> (16 * half + 8)) & 0xFF) as usize;
                    let s0 = _mm_loadl_epi64(COMPACT_SHUFFLE[m0].as_ptr().cast());
                    let s1 = _mm_loadl_epi64(COMPACT_SHUFFLE[m1].as_ptr().cast());
                    _mm_storel_epi64(dst.cast(), _mm_shuffle_epi8(h, s0));
                    dst = dst.add(KEEP_COUNT[m0] as usize);
                    _mm_storel_epi64(dst.cast(), _mm_shuffle_epi8(_mm_srli_si128::<8>(h), s1));
                    dst = dst.add(KEEP_COUNT[m1] as usize);
                }
                out_len += 32 - skip.count_ones() as usize;
                i += 32;
                continue;
            }
            let chunk_end = i + 32;
            if let Some(done) = decode_chunk_exact(body, &mut i, chunk_end, out, &mut out_len) {
                return done;
            }
        }
    }
    // SAFETY: out[..out_len] is initialized.
    unsafe { out.set_len(out_len) };
    Ok(BodyPrefixStop::Consumed(i))
}

/// AVX-512 VBMI2 variant: 64 input bytes per step, compacted with `vpcompressb`.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512vbmi2,avx2")]
unsafe fn decode_yenc_body_vbmi2(
    body: &[u8],
    safe_limit: usize,
    at_body_start: bool,
    out: &mut Vec<u8>,
) -> Result<BodyPrefixStop> {
    use std::arch::x86_64::*;
    if at_body_start && body.starts_with(b"=yend ") {
        return Ok(BodyPrefixStop::FoundYend(0));
    }
    let body_len = body.len();
    let src_ptr = body.as_ptr();
    let mut out_len = out.len();
    let mut i = 0usize;
    while i + 64 <= safe_limit {
        if out.capacity() - out_len < 64 {
            // SAFETY: out[..out_len] is initialized.
            unsafe { out.set_len(out_len) };
            out.reserve((body_len - i).max(128));
        }
        // SAFETY: i + 64 <= safe_limit <= body_len and out has >= 64 spare bytes of capacity.
        unsafe {
            let v = _mm512_loadu_si512(src_ptr.add(i).cast());
            let eq = _mm512_cmpeq_epi8_mask(v, _mm512_set1_epi8(b'=' as i8));
            let cr = _mm512_cmpeq_epi8_mask(v, _mm512_set1_epi8(13));
            let lf = _mm512_cmpeq_epi8_mask(v, _mm512_set1_epi8(10));
            let boundary_lf_eq = lf >> 63 != 0 && i + 64 < body_len && *src_ptr.add(i + 64) == b'=';
            if !chunk_needs_exact(eq, cr, lf, 1u64 << 63) && !boundary_lf_eq {
                let d = _mm512_sub_epi8(v, _mm512_set1_epi8(42));
                let decoded = _mm512_mask_sub_epi8(d, eq << 1, d, _mm512_set1_epi8(64));
                let keep = !(eq | cr | lf);
                let packed = _mm512_maskz_compress_epi8(keep, decoded);
                _mm512_storeu_si512(out.as_mut_ptr().add(out_len).cast(), packed);
                out_len += keep.count_ones() as usize;
                i += 64;
                continue;
            }
            let chunk_end = i + 64;
            if let Some(done) = decode_chunk_exact(body, &mut i, chunk_end, out, &mut out_len) {
                return done;
            }
        }
    }
    // SAFETY: out[..out_len] is initialized.
    unsafe { out.set_len(out_len) };
    Ok(BodyPrefixStop::Consumed(i))
}

#[cfg(any(
    all(target_arch = "aarch64", target_endian = "little"),
    target_arch = "x86_64"
))]
#[cfg_attr(target_arch = "aarch64", target_feature(enable = "neon"))]
#[cfg_attr(target_arch = "x86_64", target_feature(enable = "ssse3"))]
unsafe fn decode_yenc_body_simd(
    body: &[u8],
    safe_limit: usize,
    at_body_start: bool,
    out: &mut Vec<u8>,
) -> Result<BodyPrefixStop> {
    #[cfg(target_arch = "aarch64")]
    use std::arch::aarch64::*;
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::*;

    let body_len = body.len();
    let mut i = 0usize;

    if at_body_start && body.starts_with(b"=yend ") {
        return Ok(BodyPrefixStop::FoundYend(0));
    }

    #[cfg(target_arch = "aarch64")]
    let (v42, v64, v_zero, v_eq, v_cr, v_lf, v_weights) = {
        let v42 = vdupq_n_u8(42);
        let v64 = vdupq_n_u8(64);
        let v_zero = vdupq_n_u8(0);
        let v_eq = vdupq_n_u8(b'=');
        let v_cr = vdupq_n_u8(b'\r');
        let v_lf = vdupq_n_u8(b'\n');
        const BIT_WEIGHTS: [u8; 16] = [1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128];
        let v_weights = vld1q_u8(BIT_WEIGHTS.as_ptr());
        (v42, v64, v_zero, v_eq, v_cr, v_lf, v_weights)
    };

    let mut out_len = out.len();
    let mut out_cap = out.capacity();
    let src_ptr = body.as_ptr();
    let mut dst_ptr = out.as_mut_ptr();

    while i + 16 <= safe_limit {
        if out_cap - out_len < 16 {
            // SAFETY: out[..out_len] is fully initialized.
            unsafe {
                out.set_len(out_len);
            }
            out.reserve((body_len - i).max(32));
            out_cap = out.capacity();
            dst_ptr = out.as_mut_ptr();
        }

        // SAFETY: i + 16 <= safe_limit <= body_len and out_len + 16 <= out_cap.
        unsafe {
            #[cfg(target_arch = "aarch64")]
            let (decoded, eq_bits, cr_bits, lf_bits) = {
                let v = vld1q_u8(src_ptr.add(i));
                let m_eq = vceqq_u8(v, v_eq);
                let m_cr = vceqq_u8(v, v_cr);
                let m_lf = vceqq_u8(v, v_lf);

                // Compute decoded values purely in NEON in parallel with bitmask extraction:
                // shift m_eq up by 1 lane so bytes immediately after '=' get an extra -64.
                let m_escaped = vextq_u8(v_zero, m_eq, 15);
                let decoded = vsubq_u8(vsubq_u8(v, v42), vandq_u8(m_escaped, v64));

                // Pack all three 16-bit bitmasks into a single 64-bit lane via pairwise adds.
                let eq_w = vandq_u8(m_eq, v_weights);
                let cr_w = vandq_u8(m_cr, v_weights);
                let lf_w = vandq_u8(m_lf, v_weights);
                let p0 = vpaddq_u8(eq_w, cr_w);
                let p1 = vpaddq_u8(lf_w, lf_w);
                let q0 = vpaddq_u8(p0, p1);
                let r0 = vpaddq_u8(q0, q0);
                let packed: u64 = vgetq_lane_u64(vreinterpretq_u64_u8(r0), 0);

                let eq_bits = (packed & 0xFFFF) as u16;
                let cr_bits = ((packed >> 16) & 0xFFFF) as u16;
                let lf_bits = ((packed >> 32) & 0xFFFF) as u16;
                (decoded, eq_bits, cr_bits, lf_bits)
            };
            #[cfg(target_arch = "x86_64")]
            let (decoded, eq_bits, cr_bits, lf_bits) = {
                let v = _mm_loadu_si128(src_ptr.add(i).cast());
                let eq = _mm_cmpeq_epi8(v, _mm_set1_epi8(b'=' as i8));
                let cr = _mm_cmpeq_epi8(v, _mm_set1_epi8(13));
                let lf = _mm_cmpeq_epi8(v, _mm_set1_epi8(10));
                let escaped = _mm_and_si128(_mm_slli_si128::<1>(eq), _mm_set1_epi8(64));
                let decoded = _mm_sub_epi8(_mm_sub_epi8(v, _mm_set1_epi8(42)), escaped);
                (
                    decoded,
                    _mm_movemask_epi8(eq) as u16,
                    _mm_movemask_epi8(cr) as u16,
                    _mm_movemask_epi8(lf) as u16,
                )
            };

            let boundary_lf_eq =
                (lf_bits & 0x8000) != 0 && i + 16 < body_len && *src_ptr.add(i + 16) == b'=';

            if !chunk_needs_exact(eq_bits, cr_bits, lf_bits, 0x8000u16) && !boundary_lf_eq {
                let skip = eq_bits | cr_bits | lf_bits;
                let lo_skip = (skip & 0xFF) as usize;
                let hi_skip = (skip >> 8) as usize;

                let lo_dst = dst_ptr.add(out_len);
                let hi_dst = lo_dst.add(KEEP_COUNT[lo_skip] as usize);
                #[cfg(target_arch = "aarch64")]
                {
                    let lo = vld1_u8(COMPACT_SHUFFLE[lo_skip].as_ptr());
                    let hi = vld1_u8(COMPACT_SHUFFLE[hi_skip].as_ptr());
                    vst1_u8(lo_dst, vtbl1_u8(vget_low_u8(decoded), lo));
                    vst1_u8(hi_dst, vtbl1_u8(vget_high_u8(decoded), hi));
                }
                #[cfg(target_arch = "x86_64")]
                {
                    let lo = _mm_loadl_epi64(COMPACT_SHUFFLE[lo_skip].as_ptr().cast());
                    let hi = _mm_loadl_epi64(COMPACT_SHUFFLE[hi_skip].as_ptr().cast());
                    _mm_storel_epi64(lo_dst.cast(), _mm_shuffle_epi8(decoded, lo));
                    _mm_storel_epi64(
                        hi_dst.cast(),
                        _mm_shuffle_epi8(_mm_srli_si128::<8>(decoded), hi),
                    );
                }
                out_len += KEEP_COUNT[lo_skip] as usize + KEEP_COUNT[hi_skip] as usize;
                i += 16;
                continue;
            }

            // Rare boundary/control chunk: exact scalar semantics up to the chunk end.
            let chunk_end = i + 16;
            if let Some(done) = decode_chunk_exact(body, &mut i, chunk_end, out, &mut out_len) {
                return done;
            }
        }
    }

    // SAFETY: out[..out_len] is fully initialized.
    unsafe {
        out.set_len(out_len);
    }
    Ok(BodyPrefixStop::Consumed(i))
}

#[inline(always)]
fn has_byte_le(word: u64, byte: u8) -> u64 {
    let x = word ^ u64::from_le_bytes([byte; 8]);
    x.wrapping_sub(0x0101_0101_0101_0101) & !x & 0x8080_8080_8080_8080
}

#[inline(always)]
fn sub42_le(word: u64) -> u64 {
    const HI: u64 = 0x8080_8080_8080_8080;
    const C42: u64 = 0x2a2a_2a2a_2a2a_2a2a;
    ((word | HI).wrapping_sub(C42)) ^ (!word & HI)
}

fn decode_yenc_body_swar_prefix(
    body: &[u8],
    safe_limit: usize,
    at_body_start: bool,
    out: &mut Vec<u8>,
) -> Result<BodyPrefixStop> {
    #[cfg(target_arch = "x86_64")]
    let use_sse2 = crate::simd::caps().sse2();
    let body_len = body.len();
    let mut i = 0usize;

    if at_body_start && body.starts_with(b"=yend ") {
        return Ok(BodyPrefixStop::FoundYend(0));
    }

    while i + 8 <= safe_limit {
        #[cfg(target_arch = "x86_64")]
        if use_sse2 && i + 16 <= safe_limit {
            if let Some(group) = body[i..].first_chunk::<16>() {
                use std::arch::x86_64::*;
                // SAFETY: SSE2 is baseline on x86-64 and group has exactly 16 bytes.
                unsafe {
                    let v = _mm_loadu_si128(group.as_ptr().cast());
                    let control = _mm_or_si128(
                        _mm_cmpeq_epi8(v, _mm_set1_epi8(61)),
                        _mm_or_si128(
                            _mm_cmpeq_epi8(v, _mm_set1_epi8(10)),
                            _mm_cmpeq_epi8(v, _mm_set1_epi8(13)),
                        ),
                    );
                    if _mm_movemask_epi8(control) == 0 {
                        let mut bytes = [0u8; 16];
                        _mm_storeu_si128(
                            bytes.as_mut_ptr().cast(),
                            _mm_sub_epi8(v, _mm_set1_epi8(42)),
                        );
                        out.extend_from_slice(&bytes);
                        i += 16;
                        continue;
                    }
                }
            }
        }
        let word = u64::from_le_bytes(body[i..i + 8].try_into().unwrap());
        let mask = has_byte_le(word, b'=') | has_byte_le(word, b'\r') | has_byte_le(word, b'\n');
        let decoded = sub42_le(word).to_le_bytes();

        if mask == 0 {
            out.extend_from_slice(&decoded);
            i += 8;
            continue;
        }

        let first = (mask.trailing_zeros() / 8) as usize;
        out.extend_from_slice(&decoded[..first]);
        i += first;

        match body[i] {
            b'=' => {
                if i + 1 >= body_len {
                    return Err(NzbError::Integrity(
                        "Dangling yEnc escape character '=' at end of line".into(),
                    ));
                }
                let next = body[i + 1];
                if next == b'\n' || (next == b'\r' && (i + 2 >= body_len || body[i + 2] == b'\n')) {
                    return Err(NzbError::Integrity(
                        "Dangling yEnc escape character '=' at end of line".into(),
                    ));
                }
                out.push(next.wrapping_sub(106));
                i += 2;
            }
            b'\r' => {
                if i + 1 < body_len && body[i + 1] == b'\n' {
                    i += 2;
                    if body[i..].starts_with(b"=yend ") {
                        return Ok(BodyPrefixStop::FoundYend(i));
                    }
                } else if i + 1 >= body_len {
                    i += 1;
                } else {
                    out.push(b'\r'.wrapping_sub(42));
                    i += 1;
                }
            }
            b'\n' => {
                i += 1;
                if body[i..].starts_with(b"=yend ") {
                    return Ok(BodyPrefixStop::FoundYend(i));
                }
            }
            _ => unreachable!(),
        }
    }

    Ok(BodyPrefixStop::Consumed(i))
}

fn decode_yenc_body_swar<'a>(body: &'a [u8], out: &mut Vec<u8>) -> Result<(Option<&'a [u8]>, u32)> {
    let mut hasher = crc32fast::Hasher::new();
    let mut hashed_up_to = out.len();
    if body.starts_with(b"=yend ") {
        return Ok((Some(extract_line_at(body, 0)), hasher.finalize()));
    }
    let mut pos = 0usize;
    while pos < body.len() {
        let end = (pos + FUSED_CRC_CHUNK_BYTES).min(body.len());
        let chunk = &body[pos..];
        let safe_limit = if end == body.len() {
            chunk.len()
        } else {
            (end - pos).saturating_sub(8)
        };
        if safe_limit < 8 {
            break;
        }
        match decode_yenc_body_swar_prefix(chunk, safe_limit, false, out)? {
            BodyPrefixStop::FoundYend(yend_rel) => {
                if out.len() > hashed_up_to {
                    hasher.update(&out[hashed_up_to..]);
                }
                return Ok((
                    Some(extract_line_at(body, pos + yend_rel)),
                    hasher.finalize(),
                ));
            }
            BodyPrefixStop::Consumed(n) => {
                pos += n;
                if out.len() > hashed_up_to {
                    hasher.update(&out[hashed_up_to..]);
                    hashed_up_to = out.len();
                }
                if end == body.len() || n == 0 {
                    break;
                }
            }
        }
    }
    let end_line = decode_yenc_body_scalar_tail(body, pos, out)?;
    if out.len() > hashed_up_to {
        hasher.update(&out[hashed_up_to..]);
    }
    Ok((end_line, hasher.finalize()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum YencStreamPhase {
    SeekBegin,
    ExpectPart,
    Body,
    ReadingEnd,
    Done,
    Failed,
}

/// Incremental streaming yEnc decoder that decodes directly from NNTP socket read chunks
/// (using the same SIMD kernels and incremental L1-resident CRC32) without materializing
/// a full intermediate unstuffed article buffer.
pub struct YencStreamDecoder {
    phase: YencStreamPhase,
    line_buf: Vec<u8>,
    discarding_preamble_line: bool,
    raw_name: Vec<u8>,
    total_size: u64,
    part: Option<u32>,
    total_parts: Option<u32>,
    offset: u64,
    ypart_len: Option<u64>,
    expected_len: u64,
    warnings: Vec<String>,
    data: Vec<u8>,
    hasher: crc32fast::Hasher,
    at_line_start: bool,
    yend_probe: [u8; 6],
    yend_probe_len: u8,
    pending_escape: bool,
    pending_cr: bool,
    pending_escape_cr: bool,
    end_line: Option<Vec<u8>>,
    error: Option<NzbError>,
    size_hint: usize,
}

impl Drop for YencStreamDecoder {
    fn drop(&mut self) {
        if self.data.capacity() > 0 {
            let buf = std::mem::take(&mut self.data);
            crate::storage::release_article_buf(buf);
        }
    }
}

impl YencStreamDecoder {
    /// Create a new streaming decoder. `size_hint` is the optional expected article payload size
    /// in bytes (`0` if unknown).
    pub fn new(size_hint: usize) -> Self {
        Self {
            phase: YencStreamPhase::SeekBegin,
            line_buf: Vec::new(),
            discarding_preamble_line: false,
            raw_name: Vec::new(),
            total_size: 0,
            part: None,
            total_parts: None,
            offset: 0,
            ypart_len: None,
            expected_len: 0,
            warnings: Vec::new(),
            data: Vec::new(),
            hasher: crc32fast::Hasher::new(),
            at_line_start: false,
            yend_probe: [0u8; 6],
            yend_probe_len: 0,
            pending_escape: false,
            pending_cr: false,
            pending_escape_cr: false,
            end_line: None,
            error: None,
            size_hint,
        }
    }

    fn fail(&mut self, err: NzbError) {
        if self.error.is_none() {
            self.error = Some(err);
        }
        self.phase = YencStreamPhase::Failed;
    }

    fn begin_body(&mut self) {
        let expected_len = self.ypart_len.unwrap_or(self.total_size);
        self.expected_len = expected_len;
        let hint_cap = if self.size_hint > 0 {
            (self.size_hint as u64).saturating_add(4096)
        } else {
            1024 * 1024
        };
        let initial_cap = expected_len.min(hint_cap).min(32 * 1024 * 1024) as usize;
        self.data = crate::storage::acquire_article_buf(initial_cap.saturating_add(64));
        self.at_line_start = true;
        self.phase = YencStreamPhase::Body;
    }

    fn handle_begin_line(&mut self, line: &[u8]) {
        if !line.starts_with(b"=ybegin ") {
            return;
        }
        match parse_ybegin(line) {
            Ok((part, total_parts, total_size, raw_name)) => {
                self.part = part;
                self.total_parts = total_parts;
                self.total_size = total_size;
                self.raw_name = raw_name;
                if part.is_some() {
                    self.phase = YencStreamPhase::ExpectPart;
                } else {
                    self.begin_body();
                }
            }
            Err(e) => self.fail(e),
        }
    }

    fn handle_part_line(&mut self, line: &[u8]) {
        if !line.starts_with(b"=ypart ") {
            self.fail(NzbError::Integrity(
                "Multipart =ybegin missing =ypart header".into(),
            ));
            return;
        }
        match parse_ypart(line) {
            Ok((begin_1based, end_1based)) => {
                if begin_1based == 0 || end_1based < begin_1based {
                    self.fail(NzbError::Integrity(format!(
                        "Invalid =ypart range begin={begin_1based} end={end_1based}"
                    )));
                    return;
                }
                let Some(plen) = (end_1based - begin_1based).checked_add(1) else {
                    self.fail(NzbError::Integrity(format!(
                        "=ypart range length overflow begin={begin_1based} end={end_1based}"
                    )));
                    return;
                };
                let zero_based_off = begin_1based - 1;
                if usize::try_from(plen).is_err() || zero_based_off.checked_add(plen).is_none() {
                    self.fail(NzbError::Integrity(format!(
                        "=ypart range exceeds addressable bounds begin={begin_1based} end={end_1based}"
                    )));
                    return;
                }
                if end_1based > self.total_size {
                    self.warnings.push(format!(
                        "=ypart end ({end_1based}) exceeds =ybegin size hint ({})",
                        self.total_size
                    ));
                }
                self.offset = zero_based_off;
                self.ypart_len = Some(plen);
                self.begin_body();
            }
            Err(e) => self.fail(e),
        }
    }

    #[inline(always)]
    fn has_pending_body_state(&self) -> bool {
        self.at_line_start
            || self.yend_probe_len != 0
            || self.pending_escape
            || self.pending_cr
            || self.pending_escape_cr
    }

    fn feed_body_byte(&mut self, b: u8) {
        if self.pending_escape_cr {
            self.pending_escape_cr = false;
            if b == b'\n' {
                self.fail(NzbError::Integrity(
                    "Dangling yEnc escape character '=' at end of line".into(),
                ));
                return;
            }
            self.data.push(b'\r'.wrapping_sub(106));
            // Fall through to process `b` normally.
        } else if self.pending_escape {
            self.pending_escape = false;
            if b == b'\n' {
                self.fail(NzbError::Integrity(
                    "Dangling yEnc escape character '=' at end of line".into(),
                ));
                return;
            }
            if b == b'\r' {
                self.pending_escape_cr = true;
                return;
            }
            self.data.push(b.wrapping_sub(106));
            return;
        } else if self.pending_cr {
            self.pending_cr = false;
            if b == b'\n' {
                self.at_line_start = true;
                return;
            }
            self.data.push(b'\r'.wrapping_sub(42));
            // Fall through to process `b` normally.
        }

        if self.at_line_start {
            let idx = self.yend_probe_len as usize;
            if b == b"=yend "[idx] {
                self.yend_probe[idx] = b;
                self.yend_probe_len += 1;
                if self.yend_probe_len == 6 {
                    self.yend_probe_len = 0;
                    self.at_line_start = false;
                    self.line_buf.clear();
                    self.line_buf.extend_from_slice(b"=yend ");
                    self.phase = YencStreamPhase::ReadingEnd;
                }
                return;
            }
            self.at_line_start = false;
            if self.yend_probe_len > 0 {
                let probe = self.yend_probe;
                let plen = self.yend_probe_len as usize;
                self.yend_probe_len = 0;
                for &pb in &probe[..plen] {
                    self.feed_body_byte(pb);
                    if self.phase != YencStreamPhase::Body {
                        return;
                    }
                }
                self.feed_body_byte(b);
                return;
            }
        }

        match b {
            b'=' => self.pending_escape = true,
            b'\r' => self.pending_cr = true,
            b'\n' => self.at_line_start = true,
            _ => self.data.push(b.wrapping_sub(42)),
        }
    }

    fn append_control_line(&mut self, incoming: &[u8], kind: &str) -> bool {
        if self.line_buf.len().saturating_add(incoming.len()) > MAX_YENC_CONTROL_LINE + 1 {
            self.fail(NzbError::Integrity(format!(
                "yEnc {kind} exceeds maximum line length"
            )));
            return false;
        }
        self.line_buf.extend_from_slice(incoming);
        true
    }

    /// Feed the next dot-unstuffed chunk from the NNTP stream.
    pub fn feed(&mut self, mut chunk: &[u8]) {
        while !chunk.is_empty() {
            match self.phase {
                YencStreamPhase::Done | YencStreamPhase::Failed => return,
                YencStreamPhase::SeekBegin => {
                    if self.discarding_preamble_line {
                        if let Some(nl) = memchr::memchr(b'\n', chunk) {
                            chunk = &chunk[nl + 1..];
                            self.discarding_preamble_line = false;
                            continue;
                        }
                        return;
                    }
                    if let Some(nl) = memchr::memchr(b'\n', chunk) {
                        let seg = &chunk[..nl];
                        chunk = &chunk[nl + 1..];
                        if self.line_buf.is_empty() {
                            let line = seg.strip_suffix(b"\r").unwrap_or(seg);
                            if line.starts_with(b"=ybegin ") {
                                if line.len() > MAX_YENC_CONTROL_LINE {
                                    self.fail(NzbError::Integrity(
                                        "yEnc =ybegin header exceeds maximum line length".into(),
                                    ));
                                    return;
                                }
                                self.handle_begin_line(line);
                            }
                        } else {
                            let need = 8usize.saturating_sub(self.line_buf.len()).min(seg.len());
                            self.line_buf.extend_from_slice(&seg[..need]);
                            if !self.line_buf.starts_with(b"=ybegin ") {
                                self.line_buf.clear();
                                continue;
                            }
                            if !self.append_control_line(&seg[need..], "=ybegin header") {
                                return;
                            }
                            if self.line_buf.ends_with(b"\r") {
                                self.line_buf.pop();
                            }
                            if self.line_buf.len() > MAX_YENC_CONTROL_LINE {
                                self.fail(NzbError::Integrity(
                                    "yEnc =ybegin header exceeds maximum line length".into(),
                                ));
                                return;
                            }
                            let line = std::mem::take(&mut self.line_buf);
                            self.handle_begin_line(&line);
                            self.line_buf = line;
                            self.line_buf.clear();
                        }
                    } else {
                        let need = 8usize.saturating_sub(self.line_buf.len()).min(chunk.len());
                        self.line_buf.extend_from_slice(&chunk[..need]);
                        let prefix_ok = b"=ybegin ".starts_with(&self.line_buf)
                            || self.line_buf.starts_with(b"=ybegin ");
                        if !prefix_ok {
                            self.line_buf.clear();
                            self.discarding_preamble_line = true;
                            return;
                        }
                        let _ = self.append_control_line(&chunk[need..], "=ybegin header");
                        return;
                    }
                }
                YencStreamPhase::ExpectPart => {
                    if let Some(nl) = memchr::memchr(b'\n', chunk) {
                        let seg = &chunk[..nl];
                        chunk = &chunk[nl + 1..];
                        if self.line_buf.is_empty() {
                            let line = seg.strip_suffix(b"\r").unwrap_or(seg);
                            if !line.starts_with(b"=ypart ") {
                                self.fail(NzbError::Integrity(
                                    "Multipart =ybegin missing =ypart header".into(),
                                ));
                                return;
                            }
                            if line.len() > MAX_YENC_CONTROL_LINE {
                                self.fail(NzbError::Integrity(
                                    "yEnc =ypart header exceeds maximum line length".into(),
                                ));
                                return;
                            }
                            self.handle_part_line(line);
                        } else {
                            let need = 7usize.saturating_sub(self.line_buf.len()).min(seg.len());
                            self.line_buf.extend_from_slice(&seg[..need]);
                            if !self.line_buf.starts_with(b"=ypart ") {
                                self.fail(NzbError::Integrity(
                                    "Multipart =ybegin missing =ypart header".into(),
                                ));
                                return;
                            }
                            if !self.append_control_line(&seg[need..], "=ypart header") {
                                return;
                            }
                            if self.line_buf.ends_with(b"\r") {
                                self.line_buf.pop();
                            }
                            if self.line_buf.len() > MAX_YENC_CONTROL_LINE {
                                self.fail(NzbError::Integrity(
                                    "yEnc =ypart header exceeds maximum line length".into(),
                                ));
                                return;
                            }
                            let line = std::mem::take(&mut self.line_buf);
                            self.handle_part_line(&line);
                            self.line_buf = line;
                            self.line_buf.clear();
                        }
                    } else {
                        let need = 7usize.saturating_sub(self.line_buf.len()).min(chunk.len());
                        self.line_buf.extend_from_slice(&chunk[..need]);
                        let prefix_ok = b"=ypart ".starts_with(&self.line_buf)
                            || self.line_buf.starts_with(b"=ypart ");
                        if !prefix_ok {
                            self.fail(NzbError::Integrity(
                                "Multipart =ybegin missing =ypart header".into(),
                            ));
                            return;
                        }
                        let _ = self.append_control_line(&chunk[need..], "=ypart header");
                        return;
                    }
                }
                YencStreamPhase::Body => {
                    let prev_out_len = self.data.len();
                    let mut i = 0usize;
                    while i < chunk.len() && self.has_pending_body_state() {
                        self.feed_body_byte(chunk[i]);
                        i += 1;
                        if self.phase != YencStreamPhase::Body {
                            break;
                        }
                    }
                    if self.phase == YencStreamPhase::Body {
                        let rem = &chunk[i..];
                        if rem.len() >= 24 {
                            let safe_limit = rem.len() - 8;
                            match decode_yenc_body_prefix(rem, safe_limit, false, &mut self.data) {
                                Ok(BodyPrefixStop::FoundYend(yend_rel)) => {
                                    if self.data.len() > prev_out_len {
                                        self.hasher.update(&self.data[prev_out_len..]);
                                    }
                                    self.line_buf.clear();
                                    self.phase = YencStreamPhase::ReadingEnd;
                                    chunk = &rem[yend_rel..];
                                    continue;
                                }
                                Ok(BodyPrefixStop::Consumed(consumed)) => {
                                    i += consumed;
                                }
                                Err(e) => {
                                    self.fail(e);
                                    return;
                                }
                            }
                        }
                        while i < chunk.len() && self.phase == YencStreamPhase::Body {
                            self.feed_body_byte(chunk[i]);
                            i += 1;
                        }
                    }
                    if self.data.len() > prev_out_len {
                        self.hasher.update(&self.data[prev_out_len..]);
                    }
                    chunk = &chunk[i..];
                }
                YencStreamPhase::ReadingEnd => {
                    if let Some(nl) = memchr::memchr(b'\n', chunk) {
                        let seg = &chunk[..nl];
                        if !self.append_control_line(seg, "=yend trailer") {
                            return;
                        }
                        if self.line_buf.ends_with(b"\r") {
                            self.line_buf.pop();
                        }
                        if self.line_buf.len() > MAX_YENC_CONTROL_LINE {
                            self.fail(NzbError::Integrity(
                                "yEnc =yend trailer exceeds maximum line length".into(),
                            ));
                            return;
                        }
                        self.end_line = Some(std::mem::take(&mut self.line_buf));
                        self.phase = YencStreamPhase::Done;
                        return;
                    } else {
                        let _ = self.append_control_line(chunk, "=yend trailer");
                        return;
                    }
                }
            }
        }
    }

    /// Finalize the streaming decode after the NNTP `.\r\n` terminator is reached.
    pub fn finish(mut self) -> Result<YencFrame> {
        // Flush any unterminated final line (no trailing `\n` before EOF).
        if !self.line_buf.is_empty() {
            if self.line_buf.ends_with(b"\r") {
                self.line_buf.pop();
            }
            match self.phase {
                YencStreamPhase::SeekBegin => {
                    if self.line_buf.starts_with(b"=ybegin ") {
                        if self.line_buf.len() > MAX_YENC_CONTROL_LINE {
                            self.fail(NzbError::Integrity(
                                "yEnc =ybegin header exceeds maximum line length".into(),
                            ));
                        } else {
                            let line = std::mem::take(&mut self.line_buf);
                            self.handle_begin_line(&line);
                        }
                    }
                }
                YencStreamPhase::ExpectPart => {
                    if !self.line_buf.starts_with(b"=ypart ") {
                        self.fail(NzbError::Integrity(
                            "Multipart =ybegin missing =ypart header".into(),
                        ));
                    } else if self.line_buf.len() > MAX_YENC_CONTROL_LINE {
                        self.fail(NzbError::Integrity(
                            "yEnc =ypart header exceeds maximum line length".into(),
                        ));
                    } else {
                        let line = std::mem::take(&mut self.line_buf);
                        self.handle_part_line(&line);
                    }
                }
                YencStreamPhase::ReadingEnd => {
                    if self.line_buf.len() > MAX_YENC_CONTROL_LINE {
                        self.fail(NzbError::Integrity(
                            "yEnc =yend trailer exceeds maximum line length".into(),
                        ));
                    } else {
                        self.end_line = Some(std::mem::take(&mut self.line_buf));
                        self.phase = YencStreamPhase::Done;
                    }
                }
                _ => {}
            }
        }

        if let Some(err) = self.error.take() {
            return Err(err);
        }

        match self.phase {
            YencStreamPhase::SeekBegin => {
                return Err(NzbError::Integrity("Missing =ybegin header".into()));
            }
            YencStreamPhase::ExpectPart => {
                return Err(NzbError::Integrity(
                    "Truncated yEnc stream after =ybegin".into(),
                ));
            }
            YencStreamPhase::Body => {
                if self.pending_escape || self.pending_escape_cr || self.yend_probe_len == 1 {
                    return Err(NzbError::Integrity(
                        "Dangling yEnc escape character '=' at end of line".into(),
                    ));
                }
                return Err(NzbError::Integrity(
                    "Truncated yEnc article: missing =yend trailer".into(),
                ));
            }
            YencStreamPhase::ReadingEnd | YencStreamPhase::Done => {}
            YencStreamPhase::Failed => {
                return Err(NzbError::Integrity("yEnc stream decode failed".into()));
            }
        }

        let end_line = self.end_line.as_deref().ok_or_else(|| {
            NzbError::Integrity("Truncated yEnc article: missing =yend trailer".into())
        })?;
        let (yend_size, yend_part, pcrc32, crc32) = parse_yend(end_line)?;

        match (self.part, yend_part) {
            (Some(bp), Some(ep)) if bp != ep => {
                return Err(NzbError::Integrity(format!(
                    "yEnc part number mismatch: =ybegin part={bp} vs =yend part={ep}"
                )));
            }
            (None, Some(ep)) if ep != 1 => {
                return Err(NzbError::Integrity("=ybegin/=yend part mismatch".into()));
            }
            _ => {}
        }

        let actual_len = self.data.len() as u64;
        if actual_len != yend_size {
            return Err(NzbError::Integrity(format!(
                "yEnc decoded length ({actual_len}) != =yend size ({yend_size})"
            )));
        }

        if let Some(plen) = self.ypart_len {
            if actual_len != plen {
                return Err(NzbError::Integrity(format!(
                    "yEnc decoded length ({actual_len}) != =ypart range length ({plen})"
                )));
            }
        } else if actual_len != self.total_size {
            return Err(NzbError::Integrity(format!(
                "Single-part yEnc decoded length ({actual_len}) != =ybegin size ({})",
                self.total_size
            )));
        }

        let actual_crc32 = self.hasher.clone().finalize();
        let declared_part_crc32 = if self.part.is_some() {
            pcrc32
        } else {
            crc32.or(pcrc32)
        };
        if let Some(expected_crc) = declared_part_crc32 {
            if actual_crc32 != expected_crc {
                return Err(NzbError::Integrity(format!(
                    "yEnc CRC32 mismatch: expected {expected_crc:08x}, got {actual_crc32:08x}"
                )));
            }
        } else {
            self.warnings
                .push("Missing CRC32/pCRC32 in =yend trailer".into());
        }

        let raw_name = std::mem::take(&mut self.raw_name);
        let name = String::from_utf8_lossy(&raw_name).into_owned();
        let data = std::mem::take(&mut self.data);
        let warnings = std::mem::take(&mut self.warnings);

        Ok(YencFrame {
            name,
            raw_name,
            total_size: self.total_size,
            part: self.part,
            total_parts: self.total_parts,
            offset: self.offset,
            expected_len: self.expected_len,
            data,
            actual_crc32,
            declared_part_crc32,
            declared_file_crc32: crc32,
            warnings,
        })
    }
}

fn decode_yenc_body_scalar_tail<'a>(
    body: &'a [u8],
    mut i: usize,
    out: &mut Vec<u8>,
) -> Result<Option<&'a [u8]>> {
    let body_len = body.len();
    while i < body_len {
        match body[i] {
            b'=' => {
                if i + 1 >= body_len {
                    return Err(NzbError::Integrity(
                        "Dangling yEnc escape character '=' at end of line".into(),
                    ));
                }
                let next = body[i + 1];
                if next == b'\n' || (next == b'\r' && (i + 2 >= body_len || body[i + 2] == b'\n')) {
                    return Err(NzbError::Integrity(
                        "Dangling yEnc escape character '=' at end of line".into(),
                    ));
                }
                out.push(next.wrapping_sub(106));
                i += 2;
            }
            b'\r' => {
                if i + 1 < body_len && body[i + 1] == b'\n' {
                    i += 2;
                    if body[i..].starts_with(b"=yend ") {
                        return Ok(Some(extract_line_at(body, i)));
                    }
                } else if i + 1 >= body_len {
                    i += 1;
                } else {
                    out.push(b'\r'.wrapping_sub(42));
                    i += 1;
                }
            }
            b'\n' => {
                i += 1;
                if body[i..].starts_with(b"=yend ") {
                    return Ok(Some(extract_line_at(body, i)));
                }
            }
            b => {
                out.push(b.wrapping_sub(42));
                i += 1;
            }
        }
    }
    Ok(None)
}

/// Encode bytes into a yEnc article (without NNTP dot-stuffing).
/// `part_info` is `Some((part_num, total_parts, begin_1based, end_1based, total_file_size, optional_file_crc32))`
/// or `None` for single-part encoding.
pub fn encode_yenc(
    data: &[u8],
    filename: &str,
    line_len: usize,
    part_info: Option<(u32, u32, u64, u64, u64, Option<u32>)>,
) -> Vec<u8> {
    let line_len = line_len.max(16);
    let part_crc = crc32fast::hash(data);
    let mut out = Vec::with_capacity(data.len() + data.len() / 16 + 256);

    match part_info {
        Some((part, total, begin, end, total_size, file_crc)) => {
            out.extend_from_slice(
                format!(
                    "=ybegin part={part} total={total} line={line_len} size={total_size} name={filename}\r\n"
                )
                .as_bytes(),
            );
            out.extend_from_slice(format!("=ypart begin={begin} end={end}\r\n").as_bytes());
            encode_yenc_body(data, line_len, &mut out);
            if let Some(fcrc) = file_crc {
                out.extend_from_slice(
                    format!(
                        "=yend size={} part={part} pcrc32={part_crc:08x} crc32={fcrc:08x}\r\n",
                        data.len()
                    )
                    .as_bytes(),
                );
            } else {
                out.extend_from_slice(
                    format!(
                        "=yend size={} part={part} pcrc32={part_crc:08x}\r\n",
                        data.len()
                    )
                    .as_bytes(),
                );
            }
        }
        None => {
            out.extend_from_slice(
                format!(
                    "=ybegin line={line_len} size={} name={filename}\r\n",
                    data.len()
                )
                .as_bytes(),
            );
            encode_yenc_body(data, line_len, &mut out);
            out.extend_from_slice(
                format!("=yend size={} crc32={part_crc:08x}\r\n", data.len()).as_bytes(),
            );
        }
    }

    out
}

fn encode_yenc_body(data: &[u8], line_len: usize, out: &mut Vec<u8>) {
    let mut col = 0usize;
    for (idx, &raw_byte) in data.iter().enumerate() {
        let shifted = raw_byte.wrapping_add(42);
        let is_last_on_line = col + 1 >= line_len || idx + 1 == data.len();
        let needs_escape = matches!(shifted, 0x00 | 0x0A | 0x0D | 0x3D)
            || (col == 0 && (shifted == b'.' || shifted == b' ' || shifted == b'\t'))
            || (is_last_on_line && (shifted == b' ' || shifted == b'\t'));
        if needs_escape {
            out.push(b'=');
            out.push(shifted.wrapping_add(64));
            col += 2;
        } else {
            out.push(shifted);
            col += 1;
        }
        if col >= line_len {
            out.extend_from_slice(b"\r\n");
            col = 0;
        }
    }
    if col > 0 || data.is_empty() {
        out.extend_from_slice(b"\r\n");
    }
}

type YBeginFields = (Option<u32>, Option<u32>, u64, Vec<u8>);
type YEndFields = (u64, Option<u32>, Option<u32>, Option<u32>);

fn parse_ybegin(line: &[u8]) -> Result<YBeginFields> {
    let rest = line
        .strip_prefix(b"=ybegin ")
        .ok_or_else(|| NzbError::Integrity("Malformed =ybegin".into()))?;
    // `name=` is always the last field and may contain spaces or non-UTF8 bytes.
    let (kv_part, raw_name) = match find_subslice(rest, b" name=") {
        Some(pos) => (&rest[..pos], rest[pos + 6..].to_vec()),
        None => match rest.strip_prefix(b"name=") {
            Some(n) => (&b""[..], n.to_vec()),
            None => return Err(NzbError::Integrity("=ybegin missing name= field".into())),
        },
    };

    let mut part = None;
    let mut total = None;
    let mut size = None;

    for tok in kv_part.split(|&b| b == b' ') {
        if tok.is_empty() {
            continue;
        }
        if let Some(v) = tok.strip_prefix(b"part=") {
            let p = parse_ascii_u32(v)
                .filter(|&n| n >= 1)
                .ok_or_else(|| NzbError::Integrity("=ybegin invalid part= field".into()))?;
            part = Some(p);
        } else if let Some(v) = tok.strip_prefix(b"total=") {
            let t = parse_ascii_u32(v)
                .filter(|&n| n >= 1)
                .ok_or_else(|| NzbError::Integrity("=ybegin invalid total= field".into()))?;
            total = Some(t);
        } else if let Some(v) = tok.strip_prefix(b"size=") {
            let s = parse_ascii_u64(v)
                .ok_or_else(|| NzbError::Integrity("=ybegin invalid size= field".into()))?;
            size = Some(s);
        }
    }

    let total_size =
        size.ok_or_else(|| NzbError::Integrity("=ybegin missing valid size= field".into()))?;

    Ok((part, total, total_size, raw_name))
}

fn parse_ypart(line: &[u8]) -> Result<(u64, u64)> {
    let rest = line
        .strip_prefix(b"=ypart ")
        .ok_or_else(|| NzbError::Integrity("Malformed =ypart".into()))?;
    let mut begin = None;
    let mut end = None;
    for tok in rest.split(|&b| b == b' ') {
        if let Some(v) = tok.strip_prefix(b"begin=") {
            begin = parse_ascii_u64(v);
        } else if let Some(v) = tok.strip_prefix(b"end=") {
            end = parse_ascii_u64(v);
        }
    }
    match (begin, end) {
        (Some(b), Some(e)) => Ok((b, e)),
        _ => Err(NzbError::Integrity("=ypart missing begin= or end=".into())),
    }
}

fn parse_yend(line: &[u8]) -> Result<YEndFields> {
    let rest = line
        .strip_prefix(b"=yend ")
        .ok_or_else(|| NzbError::Integrity("Malformed =yend".into()))?;
    let mut size = None;
    let mut part = None;
    let mut pcrc32 = None;
    let mut crc32 = None;
    for tok in rest.split(|&b| b == b' ') {
        if tok.is_empty() {
            continue;
        }
        if let Some(v) = tok.strip_prefix(b"size=") {
            let s = parse_ascii_u64(v)
                .ok_or_else(|| NzbError::Integrity("=yend invalid size= field".into()))?;
            size = Some(s);
        } else if let Some(v) = tok.strip_prefix(b"part=") {
            let p = parse_ascii_u32(v)
                .filter(|&n| n >= 1)
                .ok_or_else(|| NzbError::Integrity("=yend invalid part= field".into()))?;
            part = Some(p);
        } else if let Some(v) = tok.strip_prefix(b"pcrc32=") {
            let trimmed = trim_ascii_bytes(v);
            if !trimmed.is_empty() {
                let c = parse_ascii_hex_u32(trimmed)
                    .ok_or_else(|| NzbError::Integrity("=yend invalid pcrc32= field".into()))?;
                pcrc32 = Some(c);
            }
        } else if let Some(v) = tok.strip_prefix(b"crc32=") {
            let trimmed = trim_ascii_bytes(v);
            if !trimmed.is_empty() {
                let c = parse_ascii_hex_u32(trimmed)
                    .ok_or_else(|| NzbError::Integrity("=yend invalid crc32= field".into()))?;
                crc32 = Some(c);
            }
        }
    }
    let size = size.ok_or_else(|| NzbError::Integrity("=yend missing valid size= field".into()))?;
    Ok((size, part, pcrc32, crc32))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn trim_ascii_bytes(b: &[u8]) -> &[u8] {
    let start = b
        .iter()
        .position(|c| !c.is_ascii_whitespace())
        .unwrap_or(b.len());
    let end = b
        .iter()
        .rposition(|c| !c.is_ascii_whitespace())
        .map_or(start, |i| i + 1);
    &b[start..end]
}

fn parse_ascii_u64(b: &[u8]) -> Option<u64> {
    let s = std::str::from_utf8(trim_ascii_bytes(b)).ok()?;
    if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok()
}

fn parse_ascii_u32(b: &[u8]) -> Option<u32> {
    let s = std::str::from_utf8(trim_ascii_bytes(b)).ok()?;
    if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse::<u32>().ok()
}

fn parse_ascii_hex_u32(b: &[u8]) -> Option<u32> {
    let s = std::str::from_utf8(trim_ascii_bytes(b)).ok()?;
    if s.is_empty() || s.len() > 8 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(s, 16).ok()
}

#[cfg(test)]
mod tests;
