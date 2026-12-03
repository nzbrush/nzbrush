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
        if end_1based > total_size {
            return Err(NzbError::Integrity(format!(
                "=ypart end ({end_1based}) exceeds =ybegin size ({total_size})"
            )));
        }
        offset = begin_1based - 1;
        ypart_len = Some(end_1based - begin_1based + 1);
    }

    if pos > raw.len() {
        return Err(NzbError::Integrity(
            "Truncated yEnc article: missing =yend trailer".into(),
        ));
    }

    let expected_len = ypart_len.unwrap_or(total_size);
    // Decoded payload cannot exceed raw input length; reserve +16 bytes of slack for SIMD stores.
    let initial_cap = expected_len
        .min(raw.len() as u64)
        .min(32 * 1024 * 1024) as usize;
    let mut data = Vec::with_capacity(initial_cap.saturating_add(16));

    let body = &raw[pos..];
    let end_line = decode_yenc_body_fast(body, &mut data)?.ok_or_else(|| {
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

    let actual_crc32 = crc32fast::hash(&data);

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
    match rem.iter().position(|&b| b == b'\n') {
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
    match rem.iter().position(|&b| b == b'\n') {
        Some(nl) => rem[..nl].strip_suffix(b"\r").unwrap_or(&rem[..nl]),
        None => rem.strip_suffix(b"\r").unwrap_or(rem),
    }
}

#[inline]
fn decode_yenc_body_fast<'a>(body: &'a [u8], out: &mut Vec<u8>) -> Result<Option<&'a [u8]>> {
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is a mandatory baseline architectural feature on aarch64.
        unsafe { decode_yenc_body_neon(body, out) }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        decode_yenc_body_swar(body, out)
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn decode_yenc_body_neon<'a>(
    body: &'a [u8],
    out: &mut Vec<u8>,
) -> Result<Option<&'a [u8]>> {
    use std::arch::aarch64::*;

    let body_len = body.len();
    let mut i = 0usize;

    if body.starts_with(b"=yend ") {
        return Ok(Some(extract_line_at(body, 0)));
    }

    let v42 = vdupq_n_u8(42);
    let v_eq = vdupq_n_u8(b'=');
    let v_cr = vdupq_n_u8(b'\r');
    let v_lf = vdupq_n_u8(b'\n');

    let mut out_len = out.len();
    let mut out_cap = out.capacity();
    let src_ptr = body.as_ptr();
    let mut dst_ptr = out.as_mut_ptr();

    while i + 16 <= body_len {
        if out_cap - out_len < 16 {
            // SAFETY: out[..out_len] is fully initialized.
            unsafe {
                out.set_len(out_len);
            }
            out.reserve((body_len - i).max(16));
            out_cap = out.capacity();
            dst_ptr = out.as_mut_ptr();
        }

        // SAFETY: i + 16 <= body_len and out_len + 16 <= out_cap.
        unsafe {
            let v = vld1q_u8(src_ptr.add(i));
            let decoded = vsubq_u8(v, v42);
            let m_eq = vceqq_u8(v, v_eq);
            let m_cr = vceqq_u8(v, v_cr);
            let m_lf = vceqq_u8(v, v_lf);
            let m_any = vorrq_u8(m_eq, vorrq_u8(m_cr, m_lf));
            let narrowed = vshrn_n_u16(vreinterpretq_u16_u8(m_any), 4);
            let mask: u64 = vget_lane_u64(vreinterpret_u64_u8(narrowed), 0);

            vst1q_u8(dst_ptr.add(out_len), decoded);

            if mask == 0 {
                i += 16;
                out_len += 16;
                continue;
            }

            let first = (mask.trailing_zeros() / 4) as usize;
            i += first;
            out_len += first;

            // `first <= 15`, so `out_len < out_cap` still holds for writing 1 byte.
            match *src_ptr.add(i) {
                b'=' => {
                    if i + 1 >= body_len {
                        out.set_len(out_len);
                        return Err(NzbError::Integrity(
                            "Dangling yEnc escape character '=' at end of line".into(),
                        ));
                    }
                    let next = *src_ptr.add(i + 1);
                    if next == b'\n'
                        || (next == b'\r' && (i + 2 >= body_len || *src_ptr.add(i + 2) == b'\n'))
                    {
                        out.set_len(out_len);
                        return Err(NzbError::Integrity(
                            "Dangling yEnc escape character '=' at end of line".into(),
                        ));
                    }
                    *dst_ptr.add(out_len) = next.wrapping_sub(106);
                    out_len += 1;
                    i += 2;
                }
                b'\r' => {
                    if i + 1 < body_len && *src_ptr.add(i + 1) == b'\n' {
                        i += 2;
                        if body[i..].starts_with(b"=yend ") {
                            out.set_len(out_len);
                            return Ok(Some(extract_line_at(body, i)));
                        }
                    } else if i + 1 >= body_len {
                        i += 1;
                    } else {
                        *dst_ptr.add(out_len) = b'\r'.wrapping_sub(42);
                        out_len += 1;
                        i += 1;
                    }
                }
                b'\n' => {
                    i += 1;
                    if body[i..].starts_with(b"=yend ") {
                        out.set_len(out_len);
                        return Ok(Some(extract_line_at(body, i)));
                    }
                }
                _ => unreachable!(),
            }
        }
    }

    // SAFETY: out[..out_len] is fully initialized.
    unsafe {
        out.set_len(out_len);
    }

    decode_yenc_body_scalar_tail(body, i, out)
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

#[allow(dead_code)]
fn decode_yenc_body_swar<'a>(body: &'a [u8], out: &mut Vec<u8>) -> Result<Option<&'a [u8]>> {
    let body_len = body.len();
    let mut i = 0usize;

    if body.starts_with(b"=yend ") {
        return Ok(Some(extract_line_at(body, 0)));
    }

    while i + 8 <= body_len {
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
            _ => unreachable!(),
        }
    }

    decode_yenc_body_scalar_tail(body, i, out)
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
            let mut swar_out = Vec::with_capacity(payload.len() + 16);
            let swar_end = decode_yenc_body_swar(body, &mut swar_out).unwrap();
            assert_eq!(swar_out, ref_data);
            assert_eq!(swar_end.map(|s| s.to_vec()), ref_end);

            let mut fast_out = Vec::with_capacity(payload.len() + 16);
            let fast_end = decode_yenc_body_fast(body, &mut fast_out).unwrap();
            assert_eq!(fast_out, ref_data);
            assert_eq!(fast_end.map(|s| s.to_vec()), ref_end);
        }

        // Empty body (0 bytes), LF-only line endings, bare CR inside line, escapes at 15/16 boundaries
        let special_bodies: &[&[u8]] = &[
            b"=yend size=0\r\n",
            b"=yend size=0\n",
            b"0123456789abcde=J0123456789abcdef\n=yend size=32\n",
            b"0123456789abcdef=J0123456789abcde\r\n=yend size=32\r\n",
            b"abc\rdef\r\n=yend size=7\r\n",
            b"0123456789abcd=\r\n=yend size=14\r\n",
            b"0123456789abcdef=\n=yend size=16\n",
        ];

        for &b in special_bodies {
            let ref_res = reference_decode_body_scalar(b);
            let mut swar_out = Vec::new();
            let swar_res = decode_yenc_body_swar(b, &mut swar_out)
                .map(|e| (swar_out, e.map(|s| s.to_vec())));
            let mut fast_out = Vec::new();
            let fast_res = decode_yenc_body_fast(b, &mut fast_out)
                .map(|e| (fast_out, e.map(|s| s.to_vec())));

            match ref_res {
                Ok(expected) => {
                    assert_eq!(swar_res.unwrap(), expected);
                    assert_eq!(fast_res.unwrap(), expected);
                }
                Err(_) => {
                    assert!(swar_res.is_err());
                    assert!(fast_res.is_err());
                }
            }
        }
    }
}
