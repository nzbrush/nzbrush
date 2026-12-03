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
    let mut lines = split_lines(raw).peekable();
    let mut warnings = Vec::new();

    // Locate `=ybegin `
    let begin_line = loop {
        match lines.next() {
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
        if let Some(&next_line) = lines.peek() {
            if next_line.starts_with(b"=ypart ") {
                let p_line = lines.next().unwrap();
                let (begin_1based, end_1based) = parse_ypart(p_line)?;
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
            } else {
                return Err(NzbError::Integrity(
                    "Multipart =ybegin missing =ypart header".into(),
                ));
            }
        } else {
            return Err(NzbError::Integrity(
                "Truncated yEnc stream after =ybegin".into(),
            ));
        }
    }

    let capacity = ypart_len.unwrap_or(total_size).min(32 * 1024 * 1024) as usize;
    let mut data = Vec::with_capacity(capacity);
    let mut end_line: Option<&[u8]> = None;

    for line in lines {
        if line.starts_with(b"=yend ") {
            end_line = Some(line);
            break;
        }
        decode_yenc_line(line, &mut data)?;
    }

    let end_line = end_line
        .ok_or_else(|| NzbError::Integrity("Truncated yEnc article: missing =yend trailer".into()))?;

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
    let expected_len = ypart_len.unwrap_or(total_size);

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
fn decode_yenc_line(line: &[u8], out: &mut Vec<u8>) -> Result<()> {
    let mut i = 0;
    let len = line.len();
    while i < len {
        let b = line[i];
        if b == b'=' {
            i += 1;
            if i >= len {
                return Err(NzbError::Integrity(
                    "Dangling yEnc escape character '=' at end of line".into(),
                ));
            }
            let escaped = line[i];
            out.push(escaped.wrapping_sub(64).wrapping_sub(42));
        } else {
            out.push(b.wrapping_sub(42));
        }
        i += 1;
    }
    Ok(())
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

fn split_lines(raw: &[u8]) -> impl Iterator<Item = &[u8]> {
    raw.split(|&b| b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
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
}
