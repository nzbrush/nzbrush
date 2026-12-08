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
    let initial_cap = expected_len
        .min(raw.len() as u64)
        .min(32 * 1024 * 1024) as usize;
    let mut data = crate::storage::acquire_article_buf(initial_cap.saturating_add(32));

    let body = &raw[pos..];
    let (end_line, actual_crc32) = decode_yenc_body_fast(body, &mut data)?;
    let end_line = end_line.ok_or_else(|| {
        NzbError::Integrity("Truncated yEnc article: missing =yend trailer".into())
    })?;

    let (yend_size, yend_part, pcrc32, crc32) = parse_yend(end_line)?;

    if let (Some(bp), Some(ep)) = (part, yend_part) {
        if bp != ep {
            return Err(NzbError::Integrity(format!(
                "yEnc part number mismatch: =ybegin part={bp} vs =yend part={ep}"
            )));
        }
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

    let declared_part_crc32 = if part.is_some() { pcrc32 } else { crc32.or(pcrc32) };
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
        let stop = unsafe { decode_yenc_body_simd(body, body.len(), out) }?;
        let end_line = match stop {
            BodyPrefixStop::FoundYend(pos) => Some(extract_line_at(body, pos)),
            BodyPrefixStop::Consumed(i) => decode_yenc_body_scalar_tail(body, i, out)?,
        };
        return Ok((end_line, crc32fast::hash(&out[start_out_len..])));
    }
    #[cfg(target_arch = "x86_64")]
    if crate::simd::x86_avx512_vbmi2() {
        // SAFETY: AVX-512 F/BW/VL + VBMI2 availability checked via the shared SIMD dispatch.
        let stop = unsafe { decode_yenc_body_vbmi2(body, body.len(), out) }?;
        let end_line = match stop {
            BodyPrefixStop::FoundYend(pos) => Some(extract_line_at(body, pos)),
            BodyPrefixStop::Consumed(i) => decode_yenc_body_scalar_tail(body, i, out)?,
        };
        return Ok((end_line, crc32fast::hash(&out[start_out_len..])));
    }
    #[cfg(target_arch = "x86_64")]
    if crate::simd::x86_avx2() {
        // SAFETY: AVX2 availability checked via the shared SIMD dispatch.
        let stop = unsafe { decode_yenc_body_avx2(body, body.len(), out) }?;
        let end_line = match stop {
            BodyPrefixStop::FoundYend(pos) => Some(extract_line_at(body, pos)),
            BodyPrefixStop::Consumed(i) => decode_yenc_body_scalar_tail(body, i, out)?,
        };
        return Ok((end_line, crc32fast::hash(&out[start_out_len..])));
    }
    #[cfg(target_arch = "x86_64")]
    if crate::simd::x86_ssse3() {
        // SAFETY: SSSE3 availability checked via the shared SIMD dispatch.
        let stop = unsafe { decode_yenc_body_simd(body, body.len(), out) }?;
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
    out: &mut Vec<u8>,
) -> Result<BodyPrefixStop> {
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    if crate::simd::neon() {
        // SAFETY: NEON availability checked via the shared SIMD dispatch.
        return unsafe { decode_yenc_body_simd(body, safe_limit, out) };
    }
    #[cfg(target_arch = "x86_64")]
    if crate::simd::x86_avx512_vbmi2() {
        // SAFETY: AVX-512 F/BW/VL + VBMI2 availability checked via the shared SIMD dispatch.
        return unsafe { decode_yenc_body_vbmi2(body, safe_limit, out) };
    }
    #[cfg(target_arch = "x86_64")]
    if crate::simd::x86_avx2() {
        // SAFETY: AVX2 availability checked via the shared SIMD dispatch.
        return unsafe { decode_yenc_body_avx2(body, safe_limit, out) };
    }
    #[cfg(target_arch = "x86_64")]
    if crate::simd::x86_ssse3() {
        // SAFETY: SSSE3 availability checked via the shared SIMD dispatch.
        return unsafe { decode_yenc_body_simd(body, safe_limit, out) };
    }
    decode_yenc_body_swar_prefix(body, safe_limit, out)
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
    out: &mut Vec<u8>,
) -> Result<BodyPrefixStop> {
    use std::arch::x86_64::*;
    if safe_limit == body.len() && body.starts_with(b"=yend ") {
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
                let eq_prev = _mm256_alignr_epi8::<15>(eq_v, _mm256_permute2x128_si256::<0x08>(eq_v, eq_v));
                let escaped = _mm256_and_si256(eq_prev, _mm256_set1_epi8(64));
                let decoded = _mm256_sub_epi8(_mm256_sub_epi8(v, _mm256_set1_epi8(42)), escaped);
                let skip = eq | cr | lf;
                let mut dst = out.as_mut_ptr().add(out_len);
                for (half, h) in [_mm256_castsi256_si128(decoded), _mm256_extracti128_si256::<1>(decoded)]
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
    out: &mut Vec<u8>,
) -> Result<BodyPrefixStop> {
    use std::arch::x86_64::*;
    if safe_limit == body.len() && body.starts_with(b"=yend ") {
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
    out: &mut Vec<u8>,
) -> Result<BodyPrefixStop> {
    #[cfg(target_arch = "aarch64")]
    use std::arch::aarch64::*;
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::*;

    let body_len = body.len();
    let mut i = 0usize;

    if safe_limit == body_len && body.starts_with(b"=yend ") {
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
    out: &mut Vec<u8>,
) -> Result<BodyPrefixStop> {
    #[cfg(target_arch = "x86_64")]
    let use_sse2 = crate::simd::caps().sse2();
    let body_len = body.len();
    let mut i = 0usize;

    if safe_limit == body_len && body.starts_with(b"=yend ") {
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
                if next == b'\n'
                    || (next == b'\r' && (i + 2 >= body_len || body[i + 2] == b'\n'))
                {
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
        match decode_yenc_body_swar_prefix(chunk, safe_limit, out)? {
            BodyPrefixStop::FoundYend(yend_rel) => {
                if out.len() > hashed_up_to {
                    hasher.update(&out[hashed_up_to..]);
                }
                return Ok((Some(extract_line_at(body, pos + yend_rel)), hasher.finalize()));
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

    /// Feed the next dot-unstuffed chunk from the NNTP stream.
    pub fn feed(&mut self, mut chunk: &[u8]) {
        const MAX_HEADER_LINE: usize = 64 * 1024;
        while !chunk.is_empty() {
            match self.phase {
                YencStreamPhase::Done | YencStreamPhase::Failed => return,
                YencStreamPhase::SeekBegin => {
                    if let Some(nl) = memchr::memchr(b'\n', chunk) {
                        let seg = &chunk[..nl];
                        chunk = &chunk[nl + 1..];
                        if self.line_buf.is_empty() {
                            let line = seg.strip_suffix(b"\r").unwrap_or(seg);
                            self.handle_begin_line(line);
                        } else {
                            let rem_cap = MAX_HEADER_LINE.saturating_sub(self.line_buf.len());
                            self.line_buf.extend_from_slice(&seg[..seg.len().min(rem_cap)]);
                            if self.line_buf.ends_with(b"\r") {
                                self.line_buf.pop();
                            }
                            let line = std::mem::take(&mut self.line_buf);
                            self.handle_begin_line(&line);
                            self.line_buf = line;
                            self.line_buf.clear();
                        }
                    } else {
                        let rem_cap = MAX_HEADER_LINE.saturating_sub(self.line_buf.len());
                        self.line_buf
                            .extend_from_slice(&chunk[..chunk.len().min(rem_cap)]);
                        return;
                    }
                }
                YencStreamPhase::ExpectPart => {
                    if let Some(nl) = memchr::memchr(b'\n', chunk) {
                        let seg = &chunk[..nl];
                        chunk = &chunk[nl + 1..];
                        if self.line_buf.is_empty() {
                            let line = seg.strip_suffix(b"\r").unwrap_or(seg);
                            self.handle_part_line(line);
                        } else {
                            let rem_cap = MAX_HEADER_LINE.saturating_sub(self.line_buf.len());
                            self.line_buf.extend_from_slice(&seg[..seg.len().min(rem_cap)]);
                            if self.line_buf.ends_with(b"\r") {
                                self.line_buf.pop();
                            }
                            let line = std::mem::take(&mut self.line_buf);
                            self.handle_part_line(&line);
                            self.line_buf = line;
                            self.line_buf.clear();
                        }
                    } else {
                        let rem_cap = MAX_HEADER_LINE.saturating_sub(self.line_buf.len());
                        self.line_buf
                            .extend_from_slice(&chunk[..chunk.len().min(rem_cap)]);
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
                            match decode_yenc_body_prefix(rem, safe_limit, &mut self.data) {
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
                        let rem_cap = MAX_HEADER_LINE.saturating_sub(self.line_buf.len());
                        self.line_buf.extend_from_slice(&seg[..seg.len().min(rem_cap)]);
                        if self.line_buf.ends_with(b"\r") {
                            self.line_buf.pop();
                        }
                        self.end_line = Some(std::mem::take(&mut self.line_buf));
                        self.phase = YencStreamPhase::Done;
                        return;
                    } else {
                        let rem_cap = MAX_HEADER_LINE.saturating_sub(self.line_buf.len());
                        self.line_buf
                            .extend_from_slice(&chunk[..chunk.len().min(rem_cap)]);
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
                    let line = std::mem::take(&mut self.line_buf);
                    self.handle_begin_line(&line);
                }
                YencStreamPhase::ExpectPart => {
                    let line = std::mem::take(&mut self.line_buf);
                    self.handle_part_line(&line);
                }
                YencStreamPhase::ReadingEnd => {
                    self.end_line = Some(std::mem::take(&mut self.line_buf));
                    self.phase = YencStreamPhase::Done;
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

        if let (Some(bp), Some(ep)) = (self.part, yend_part) {
            if bp != ep {
                return Err(NzbError::Integrity(format!(
                    "yEnc part number mismatch: =ybegin part={bp} vs =yend part={ep}"
                )));
            }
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
                if next == b'\n'
                    || (next == b'\r' && (i + 2 >= body_len || body[i + 2] == b'\n'))
                {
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
            part = parse_ascii_u32(v);
        } else if let Some(v) = tok.strip_prefix(b"total=") {
            total = parse_ascii_u32(v);
        } else if let Some(v) = tok.strip_prefix(b"size=") {
            size = parse_ascii_u64(v);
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
        if let Some(v) = tok.strip_prefix(b"size=") {
            size = parse_ascii_u64(v);
        } else if let Some(v) = tok.strip_prefix(b"part=") {
            part = parse_ascii_u32(v);
        } else if let Some(v) = tok.strip_prefix(b"pcrc32=") {
            pcrc32 = parse_ascii_hex_u32(v);
        } else if let Some(v) = tok.strip_prefix(b"crc32=") {
            crc32 = parse_ascii_hex_u32(v);
        }
    }
    let size =
        size.ok_or_else(|| NzbError::Integrity("=yend missing valid size= field".into()))?;
    Ok((size, part, pcrc32, crc32))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn parse_ascii_u64(b: &[u8]) -> Option<u64> {
    std::str::from_utf8(b).ok()?.trim().parse::<u64>().ok()
}

fn parse_ascii_u32(b: &[u8]) -> Option<u32> {
    std::str::from_utf8(b).ok()?.trim().parse::<u32>().ok()
}

fn parse_ascii_hex_u32(b: &[u8]) -> Option<u32> {
    let s = std::str::from_utf8(b).ok()?.trim();
    u32::from_str_radix(s, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_three_part_fixture_exact_hashes() {
        let mut payload = Vec::with_capacity(2048);
        for _ in 0..8 {
            for b in 0u8..=255u8 {
                payload.push(b);
            }
        }
        assert_eq!(crc32fast::hash(&payload), 0x9f5edd58);
        let p1 = &payload[0..700];
        let p2 = &payload[700..1500];
        let p3 = &payload[1500..2048];
        assert_eq!(crc32fast::hash(p1), 0x2e185bd1);
        assert_eq!(crc32fast::hash(p2), 0xe4260696);
        assert_eq!(crc32fast::hash(p3), 0x3f14bdf8);

        let enc1 = encode_yenc(p1, "payload.bin", 128, Some((1, 3, 1, 700, 2048, None)));
        let enc2 = encode_yenc(p2, "payload.bin", 128, Some((2, 3, 701, 1500, 2048, None)));
        let enc3 = encode_yenc(
            p3,
            "payload.bin",
            128,
            Some((3, 3, 1501, 2048, 2048, Some(0x9f5edd58))),
        );

        let f1 = decode_yenc(&enc1).unwrap();
        let f2 = decode_yenc(&enc2).unwrap();
        let f3 = decode_yenc(&enc3).unwrap();

        assert_eq!(f1.offset, 0);
        assert_eq!(f1.data, p1);
        assert_eq!(f2.offset, 700);
        assert_eq!(f2.data, p2);
        assert_eq!(f3.offset, 1500);
        assert_eq!(f3.data, p3);
        assert_eq!(f3.declared_file_crc32, Some(0x9f5edd58));
    }

    #[test]
    fn test_corrupt_pcrc32_rejected() {
        let data = b"hello world yEnc test";
        let mut enc = encode_yenc(data, "a.bin", 128, Some((1, 1, 1, data.len() as u64, data.len() as u64, None)));
        let s = String::from_utf8_lossy(&enc).replace("pcrc32=", "pcrc32=deadbeef ");
        enc = s.into_bytes();
        // Actually corrupt the hex value cleanly:
        let enc2 = encode_yenc(data, "a.bin", 128, Some((1, 1, 1, data.len() as u64, data.len() as u64, None)));
        let pos = find_subslice(&enc2, b"pcrc32=").unwrap() + 7;
        let mut bad = enc2.clone();
        bad[pos] = if bad[pos] == b'0' { b'1' } else { b'0' };
        let err = decode_yenc(&bad).unwrap_err();
        assert!(err.to_string().contains("CRC32 mismatch"), "got {err}");
        let _ = enc;
    }

    #[test]
    fn test_non_utf8_filename_and_binary_bytes() {
        let mut raw = b"=ybegin line=128 size=4 name=bad\xff\xfe.bin\r\n".to_vec();
        let body = [0u8, 10, 13, 255];
        encode_yenc_body(&body, 128, &mut raw);
        let crc = crc32fast::hash(&body);
        raw.extend_from_slice(format!("=yend size=4 crc32={crc:08x}\r\n").as_bytes());
        let frame = decode_yenc(&raw).unwrap();
        assert_eq!(frame.data, body);
        assert_eq!(frame.raw_name, b"bad\xff\xfe.bin");
    }

    fn reference_decode_body_scalar(body: &[u8]) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
        let mut out = Vec::new();
        for line in body
            .split(|&b| b == b'\n')
            .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
        {
            if line.starts_with(b"=yend ") {
                return Ok((out, Some(line.to_vec())));
            }
            let mut i = 0;
            while i < line.len() {
                let b = line[i];
                if b == b'=' {
                    i += 1;
                    if i >= line.len() {
                        return Err(NzbError::Integrity(
                            "Dangling yEnc escape character '=' at end of line".into(),
                        ));
                    }
                    out.push(line[i].wrapping_sub(64).wrapping_sub(42));
                } else {
                    out.push(b.wrapping_sub(42));
                }
                i += 1;
            }
        }
        Ok((out, None))
    }

    #[test]
    fn test_fast_neon_and_swar_match_scalar_edge_cases() {
        // Test all 256 byte values across multiple line lengths and boundary alignments
        let mut payload = Vec::with_capacity(4096);
        for rep in 0..16u8 {
            for b in 0u8..=255u8 {
                payload.push(b.wrapping_add(rep));
            }
        }

        for &line_len in &[16usize, 17, 31, 32, 33, 64, 128, 129] {
            let enc = encode_yenc(&payload, "edge.bin", line_len, None);
            let frame = decode_yenc(&enc).unwrap();
            assert_eq!(frame.data, payload, "mismatch for line_len={line_len}");
            assert_eq!(frame.actual_crc32, crc32fast::hash(&payload));

            // Compare SWAR and fast paths directly against scalar reference on the raw body
            let mut pos = 0;
            let _ = next_line(&enc, &mut pos).unwrap();
            let body = &enc[pos..];

            let (ref_data, ref_end) = reference_decode_body_scalar(body).unwrap();
            let ref_crc = crc32fast::hash(&ref_data);
            let mut swar_out = Vec::with_capacity(payload.len() + 32);
            let (swar_end, swar_crc) = decode_yenc_body_swar(body, &mut swar_out).unwrap();
            assert_eq!(swar_out, ref_data);
            assert_eq!(swar_end.map(|s| s.to_vec()), ref_end);
            assert_eq!(swar_crc, ref_crc);

            let mut fast_out = Vec::with_capacity(payload.len() + 32);
            let (fast_end, fast_crc) = decode_yenc_body_fast(body, &mut fast_out).unwrap();
            assert_eq!(fast_out, ref_data);
            assert_eq!(fast_end.map(|s| s.to_vec()), ref_end);
            assert_eq!(fast_crc, ref_crc);
        }

        // Empty body (0 bytes), LF-only line endings, bare CR inside line, escapes at 15/16/31/32 boundaries
        let special_bodies: &[&[u8]] = &[
            b"=yend size=0\r\n",
            b"=yend size=0\n",
            b"0123456789abcde=J0123456789abcdef\n=yend size=32\n",
            b"0123456789abcdef=J0123456789abcde\r\n=yend size=32\r\n",
            b"0123456789abcdef0123456789abcde=J0123456789abcdef\r\n=yend size=48\r\n",
            b"0123456789abcdef0123456789abcdef=J0123456789abcdef\r\n=yend size=49\r\n",
            b"0123456789abcd\r\n=yend size=14\r\n",
            b"0123456789abcde\n=yend size=15\n",
            b"0123456789abcde\r\n=yend size=15\r\n",
            b"0123==J456=K=L\r\n=M0123456789abcdef\r\n=yend size=28\r\n",
            b"abc\rdef\r\n=yend size=7\r\n",
            b"0123456789abcd=\r\n=yend size=14\r\n",
            b"0123456789abcdef=\n=yend size=16\n",
        ];

        for &b in special_bodies {
            let ref_res = reference_decode_body_scalar(b);
            let mut swar_out = Vec::new();
            let swar_res = decode_yenc_body_swar(b, &mut swar_out)
                .map(|(e, crc)| (swar_out, e.map(|s| s.to_vec()), crc));
            let mut fast_out = Vec::new();
            let fast_res = decode_yenc_body_fast(b, &mut fast_out)
                .map(|(e, crc)| (fast_out, e.map(|s| s.to_vec()), crc));

            match ref_res {
                Ok((exp_data, exp_end)) => {
                    let exp_crc = crc32fast::hash(&exp_data);
                    assert_eq!(swar_res.unwrap(), (exp_data.clone(), exp_end.clone(), exp_crc));
                    assert_eq!(fast_res.unwrap(), (exp_data, exp_end, exp_crc));
                }
                Err(_) => {
                    assert!(swar_res.is_err());
                    assert!(fast_res.is_err());
                }
            }
        }
    }

    /// Every dispatch level (16/32/64-byte SIMD steps, SWAR) must match the reference decoder
    /// on encoder output and on hand-mangled bodies with escapes/CR/LF at every alignment.
    #[test]
    fn every_simd_level_matches_reference_decoder() {
        let mut x = 0x1234_5678_9ABC_DEF1u64;
        let mut rnd = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let mut bodies: Vec<Vec<u8>> = Vec::new();
        // Encoder output: dense critical bytes, many line lengths.
        for &line_len in &[16usize, 31, 32, 33, 63, 64, 65, 127, 128, 200] {
            let payload: Vec<u8> = (0..5000)
                .map(|_| {
                    let r = rnd();
                    // Bias towards bytes that encode to '=', CR, LF, NUL, TAB, '.'.
                    if r & 3 == 0 { [214u8, 227, 224, 0xD6, 0xDF, 4][(r >> 8) as usize % 6] } else { (r >> 16) as u8 }
                })
                .collect();
            let enc = encode_yenc(&payload, "x.bin", line_len, None);
            let mut pos = 0;
            let _ = next_line(&enc, &mut pos).unwrap();
            bodies.push(enc[pos..].to_vec());
        }
        // Hand-made bodies: a token (escape pair, bare CR, LF, CRLF, '==') placed at every
        // offset 0..130 inside clean filler, with and without a trailer.
        let tokens: &[&[u8]] = &[b"=J", b"==J", b"\r", b"\n", b"\r\n", b"=\r\n", b"\n=yend size=1\n", b"=\r=J"];
        for tok in tokens {
            for off in 0..130usize {
                let mut b: Vec<u8> = (0..off).map(|k| b'a' + (k % 26) as u8).collect();
                b.extend_from_slice(tok);
                b.extend((0..70).map(|k| b'A' + (k % 26) as u8));
                if off % 2 == 0 {
                    b.extend_from_slice(b"\r\n=yend size=0\r\n");
                }
                bodies.push(b);
            }
        }
        for caps in crate::simd::all_supported() {
            for body in &bodies {
                let want = reference_decode_body_scalar(body)
                    .map(|(d, e)| (crc32fast::hash(&d), d, e));
                let mut out = Vec::new();
                let got = crate::simd::with_caps(caps, || decode_yenc_body_fast(body, &mut out))
                    .map(|(e, crc)| (crc, out.clone(), e.map(<[u8]>::to_vec)));
                match (&want, &got) {
                    (Ok(w), Ok(g)) => assert_eq!(g, w, "{} body={:?}", caps.describe(), String::from_utf8_lossy(body)),
                    (Err(_), Err(_)) => {}
                    _ => panic!(
                        "{}: ok/err mismatch want={:?} got={:?} body={:?}",
                        caps.describe(),
                        want.is_ok(),
                        got.is_ok(),
                        String::from_utf8_lossy(body)
                    ),
                }
            }
        }
    }

    #[test]
    fn test_fused_l1_crc32_and_32byte_neon_large_payload() {
        // 140 KiB payload crosses >4 FUSED_CRC_CHUNK_BYTES (32 KiB) boundaries,
        // includes long clean runs (>64 bytes) and every byte value 0..=255.
        let mut payload = Vec::with_capacity(140 * 1024 + 19);
        let mut state = 0x1234_5678_9abc_def0u64;
        for i in 0..(140 * 1024 + 19) {
            if i % 512 < 256 {
                // Clean printable run (triggers 32-byte unrolled NEON fast path heavily)
                payload.push(b'A' + (i % 26) as u8);
            } else {
                // Pseudo-random full binary range (triggers escapes and special bytes at all mod-32 offsets)
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                payload.push((state >> 32) as u8);
            }
        }

        let expected_crc = crc32fast::hash(&payload);
        for &line_len in &[128usize, 256] {
            let enc = encode_yenc(&payload, "large_fused.bin", line_len, None);
            let frame = decode_yenc(&enc).unwrap();
            assert_eq!(frame.data, payload);
            assert_eq!(frame.actual_crc32, expected_crc);

            // Also verify SWAR and fast paths starting from a tiny initial capacity (forces reserve mid-stream)
            let mut pos = 0;
            let _ = next_line(&enc, &mut pos).unwrap();
            let body = &enc[pos..];
            let (ref_data, ref_end) = reference_decode_body_scalar(body).unwrap();

            let mut fast_out = Vec::with_capacity(64);
            let (fast_end, fast_crc) = decode_yenc_body_fast(body, &mut fast_out).unwrap();
            assert_eq!(fast_out, ref_data);
            assert_eq!(fast_end.map(|s| s.to_vec()), ref_end);
            assert_eq!(fast_crc, expected_crc);

            let mut swar_out = Vec::with_capacity(64);
            let (swar_end, swar_crc) = decode_yenc_body_swar(body, &mut swar_out).unwrap();
            assert_eq!(swar_out, ref_data);
            assert_eq!(swar_end.map(|s| s.to_vec()), ref_end);
            assert_eq!(swar_crc, expected_crc);
        }
    }

    #[test]
    fn test_multipart_ypart_exceeds_ybegin_size_retains_hint_and_checks_bounds() {
        // Multipart segment whose `=ypart end` exceeds bogus `=ybegin size` must decode by `=ypart`
        // while preserving `total_size` as a whole-file size hint and recording a warning.
        let payload: Vec<u8> = (0..1024).map(|i| ((i * 37 + 13) & 0xFF) as u8).collect();
        let enc = encode_yenc(
            &payload,
            "obf_seg2.bin",
            128,
            Some((2, 99, 768_001, 769_024, 500_000, None)),
        );
        let frame = decode_yenc(&enc).unwrap();
        assert_eq!(frame.part, Some(2));
        assert_eq!(frame.offset, 768_000);
        assert_eq!(frame.expected_len, 1024);
        assert_eq!(frame.total_size, 500_000);
        assert_eq!(frame.data, payload);
        assert_eq!(frame.actual_crc32, crc32fast::hash(&payload));
        assert!(
            frame.warnings.iter().any(|w| w.contains("exceeds =ybegin size hint")),
            "expected size-hint mismatch warning, got {:?}",
            frame.warnings
        );

        // Overflowing `=ypart` range (`begin=1 end=u64::MAX`) must fail cleanly without panic.
        let overflow_raw = format!(
            "=ybegin part=1 total=2 line=128 size=100 name=ovf.bin\r\n=ypart begin=1 end={}\r\nabcd\r\n=yend size=4 part=1 pcrc32=00000000\r\n",
            u64::MAX
        );
        assert!(decode_yenc(overflow_raw.as_bytes()).is_err());

        // Decoded byte count disagreeing with `=ypart` length must fail even if `=yend size` matches decoded bytes.
        let crc4 = crc32fast::hash(b"ABCD");
        let mut mismatch_raw =
            b"=ybegin part=1 total=2 line=128 size=100 name=badlen.bin\r\n=ypart begin=1 end=10\r\n"
                .to_vec();
        encode_yenc_body(b"ABCD", 128, &mut mismatch_raw);
        mismatch_raw.extend_from_slice(
            format!("=yend size=4 part=1 pcrc32={crc4:08x}\r\n").as_bytes(),
        );
        let err = decode_yenc(&mismatch_raw).unwrap_err();
        assert!(err.to_string().contains("=ypart range length"), "got {err}");

        // Single-part articles must continue rejecting `decoded_len != =ybegin size`.
        let mut single_bad = b"=ybegin line=128 size=100 name=single.bin\r\n".to_vec();
        encode_yenc_body(b"ABCD", 128, &mut single_bad);
        single_bad.extend_from_slice(format!("=yend size=4 crc32={crc4:08x}\r\n").as_bytes());
        let err_single = decode_yenc(&single_bad).unwrap_err();
        assert!(
            err_single.to_string().contains("Single-part yEnc decoded length"),
            "got {err_single}"
        );
    }

    #[test]
    fn test_stream_decoder_matches_oneshot_across_chunk_sizes_and_edge_cases() {
        let mut payload = Vec::with_capacity(4096);
        for i in 0..4096usize {
            payload.push(((i * 31 + (i >> 3)) & 0xFF) as u8);
        }
        let multipart = encode_yenc(&payload, "stream test.bin", 128, Some((2, 5, 4097, 8192, 20480, None)));
        let single = encode_yenc(&payload, "single.bin", 64, None);
        let empty = encode_yenc(&[], "empty.bin", 128, None);
        // Synthetic tricky body with `=y` at line start, `==` at line start, escaped CR (`=\rX`), bare CR, and bare LF.
        let mut tricky = b"preamble line\r\n=ybegin line=128 size=12 name=tricky.bin\r\n=yX\n==Z\r\n=\rQ\rW\n".to_vec();
        let tricky_decoded = vec![
            b'y'.wrapping_sub(106), b'X'.wrapping_sub(42),
            b'='.wrapping_sub(106), b'Z'.wrapping_sub(42),
            b'\r'.wrapping_sub(106), b'Q'.wrapping_sub(42),
            b'\r'.wrapping_sub(42), b'W'.wrapping_sub(42),
        ];
        // Pad to 12 bytes
        tricky.extend_from_slice(b"ABCD\n");
        let mut expected_tricky = tricky_decoded;
        expected_tricky.extend(b"ABCD".iter().map(|b| b.wrapping_sub(42)));
        let tcrc = crc32fast::hash(&expected_tricky);
        tricky.extend_from_slice(format!("=yend size=12 crc32={tcrc:08x}").as_bytes()); // no trailing \n!

        for sample in [&multipart, &single, &empty, &tricky] {
            let want = decode_yenc(sample).unwrap();
            for step in [1, 2, 3, 5, 7, 13, 16, 17, 31, 32, 63, 64, 127, 4096, sample.len().max(1)] {
                let mut dec = YencStreamDecoder::new(want.expected_len as usize);
                for chunk in sample.chunks(step) {
                    dec.feed(chunk);
                }
                let got = dec.finish().unwrap();
                assert_eq!(got.data, want.data, "step={step}");
                assert_eq!(got.actual_crc32, want.actual_crc32, "step={step}");
                assert_eq!(got.name, want.name, "step={step}");
                assert_eq!(got.offset, want.offset, "step={step}");
                assert_eq!(got.expected_len, want.expected_len, "step={step}");
                assert_eq!(got.part, want.part, "step={step}");
                assert_eq!(got.declared_part_crc32, want.declared_part_crc32, "step={step}");
                assert_eq!(got.declared_file_crc32, want.declared_file_crc32, "step={step}");
            }
        }

        // Error cases must match one-shot error behavior across arbitrary splits (including 1-byte).
        let bad_cases: &[&[u8]] = &[
            b"not yenc at all\r\n",
            b"=ybegin part=1 size=10 name=a.bin\r\n",
            b"=ybegin line=128 size=10 name=a.bin\r\nabcd=\r\n=yend size=5 crc32=00000000\r\n",
            b"=ybegin line=128 size=10 name=a.bin\r\n=\r\n=yend size=1 crc32=00000000\r\n",
            b"=ybegin line=128 size=10 name=a.bin\r\nabc=",
            b"=ybegin line=128 size=4 name=a.bin\r\nabcd\r\n=yend size=4 crc32=deadbeef\r\n",
            b"=ybegin line=128 size=4 name=a.bin\r\nabcd\r\n",
        ];
        for &bad in bad_cases {
            assert!(decode_yenc(bad).is_err());
            for step in [1, 3, 16, bad.len().max(1)] {
                let mut dec = YencStreamDecoder::new(0);
                for chunk in bad.chunks(step) {
                    dec.feed(chunk);
                }
                assert!(dec.finish().is_err(), "expected err for {bad:?} step={step}");
            }
        }
    }
}
