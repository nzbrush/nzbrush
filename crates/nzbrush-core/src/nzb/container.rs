use crate::error::{NzbError, Result};
use bzip2::read::BzDecoder;
use flate2::read::GzDecoder;
use std::io::Read;

/// Maximum allowed decompressed byte size for an NZB container entry (128 MiB).
pub const MAX_NZB_DECOMPRESSED_BYTES: usize = 128 * 1024 * 1024;

/// Extracted NZB entry from a raw file or compressed container.
#[derive(Debug, Clone)]
pub struct ExtractedNzbEntry {
    pub name: String,
    pub bytes: Vec<u8>,
}

/// Read a decompressed NZB byte stream with strict size and early binary/non-XML rejection bounds.
///
/// - Reads in 16 KiB chunks so decompression bombs never expand unboundedly into RAM.
/// - Within the first 64 KiB of decompressed output:
///   - Any NUL byte (`0x00`) immediately aborts decompression.
///   - Reaching 64 KiB without encountering `<` immediately aborts decompression.
/// - Exceeding `max_bytes` immediately aborts decompression.
pub fn read_bounded_nzb_stream<R: Read>(mut reader: R, max_bytes: usize) -> Result<Vec<u8>> {
    const CHUNK_SIZE: usize = 16 * 1024;
    const HEADER_SCAN_LIMIT: usize = 64 * 1024;

    let mut out = Vec::new();
    let mut chunk = [0u8; CHUNK_SIZE];
    let mut saw_angle_bracket = false;

    loop {
        let n = match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(NzbError::Archive(format!("{e}"))),
        };
        let slice = &chunk[..n];

        if out.len() < HEADER_SCAN_LIMIT {
            let scan_end = (HEADER_SCAN_LIMIT - out.len()).min(n);
            let header_part = &slice[..scan_end];
            if header_part.contains(&0u8) {
                return Err(NzbError::Parse(
                    "Compressed NZB contains invalid binary/NUL data".into(),
                ));
            }
            if !saw_angle_bracket && header_part.contains(&b'<') {
                saw_angle_bracket = true;
            }
        }

        if out.len().saturating_add(n) > max_bytes {
            return Err(NzbError::Parse(format!(
                "Decompressed NZB exceeds maximum allowed size ({max_bytes} bytes)"
            )));
        }

        out.extend_from_slice(slice);

        if out.len() >= HEADER_SCAN_LIMIT && !saw_angle_bracket {
            return Err(NzbError::Parse(
                "Compressed NZB does not appear to contain XML".into(),
            ));
        }
    }

    Ok(out)
}

const GZIP_MAGIC: &[u8] = &[0x1F, 0x8B];
const BZIP2_MAGIC: &[u8] = b"BZh";
const ZIP_MAGIC: &[u8] = &[0x50, 0x4B, 0x03, 0x04];
const SEVENZ_MAGIC: &[u8] = &[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C];
const RAR_MAGIC: &[u8] = b"Rar!\x1a\x07";

fn has_container_magic(data: &[u8]) -> bool {
    data.starts_with(GZIP_MAGIC)
        || data.starts_with(BZIP2_MAGIC)
        || data.starts_with(ZIP_MAGIC)
        || data.starts_with(SEVENZ_MAGIC)
        || data.starts_with(RAR_MAGIC)
}

/// Returns true if `data` appears to already be plain NZB XML rather than compressed bytes.
pub(super) fn looks_like_plain_nzb_xml(data: &[u8]) -> bool {
    const HEADER_SCAN_LIMIT: usize = 64 * 1024;
    if has_container_magic(data) {
        return false;
    }
    let header = &data[..data.len().min(HEADER_SCAN_LIMIT)];
    if header.contains(&0u8) {
        return false;
    }
    // Inspect only the bounded prolog and root name, without copying the payload.
    use quick_xml::events::Event;
    let mut reader = quick_xml::Reader::from_reader(header);
    reader.config_mut().trim_text(true);
    loop {
        match reader.read_event() {
            Ok(Event::Decl(_) | Event::Comment(_) | Event::PI(_) | Event::DocType(_)) => continue,
            Ok(Event::Start(root) | Event::Empty(root)) => {
                return root.local_name().as_ref().eq_ignore_ascii_case(b"nzb");
            }
            _ => return false,
        }
    }
}

/// Strip an ASCII suffix case-insensitively without slicing across UTF-8 character boundaries.
pub(super) fn strip_ascii_suffix_ignore_case<'a>(s: &'a str, suffix: &str) -> Option<&'a str> {
    if !suffix.is_ascii() {
        return None;
    }
    let split = s.len().checked_sub(suffix.len())?;
    if s.as_bytes()[split..].eq_ignore_ascii_case(suffix.as_bytes()) {
        Some(&s[..split])
    } else {
        None
    }
}

pub(super) fn strip_container_suffix(filename: &str, suffixes: &[&str]) -> String {
    let trimmed = filename.trim();
    if trimmed.is_empty() {
        return "archive.nzb".to_string();
    }
    for suffix in suffixes {
        if let Some(stripped) = strip_ascii_suffix_ignore_case(trimmed, suffix) {
            return if stripped.trim().is_empty() {
                "archive.nzb".to_string()
            } else {
                stripped.to_string()
            };
        }
    }
    if strip_ascii_suffix_ignore_case(trimmed, ".nzb").is_some() {
        return trimmed.to_string();
    }
    format!("{trimmed}.nzb")
}

fn extract_plain_xml_slice(
    filename: &str,
    data: &[u8],
    suffixes: &[&str],
) -> Result<Vec<ExtractedNzbEntry>> {
    if data.len() > MAX_NZB_DECOMPRESSED_BYTES {
        return Err(NzbError::Parse(format!(
            "Decompressed NZB exceeds maximum allowed size ({MAX_NZB_DECOMPRESSED_BYTES} bytes)"
        )));
    }
    Ok(vec![ExtractedNzbEntry {
        name: strip_container_suffix(filename, suffixes),
        bytes: data.to_vec(),
    }])
}

fn extract_plain_xml_owned(
    filename: &str,
    data: Vec<u8>,
    suffixes: &[&str],
) -> Result<Vec<ExtractedNzbEntry>> {
    if data.len() > MAX_NZB_DECOMPRESSED_BYTES {
        return Err(NzbError::Parse(format!(
            "Decompressed NZB exceeds maximum allowed size ({MAX_NZB_DECOMPRESSED_BYTES} bytes)"
        )));
    }
    Ok(vec![ExtractedNzbEntry {
        name: strip_container_suffix(filename, suffixes),
        bytes: data,
    }])
}

fn extract_gzip_container(filename: &str, data: &[u8]) -> Result<Vec<ExtractedNzbEntry>> {
    let decoder = GzDecoder::new(data);
    let out =
        read_bounded_nzb_stream(decoder, MAX_NZB_DECOMPRESSED_BYTES).map_err(|e| match e {
            NzbError::Archive(msg) => {
                NzbError::Archive(format!("Corrupt gzip container '{filename}': {msg}"))
            }
            other => other,
        })?;
    let inner_name = strip_container_suffix(filename, &[".gz", ".gzip"]);
    Ok(vec![ExtractedNzbEntry {
        name: inner_name,
        bytes: out,
    }])
}

fn extract_bzip2_container(filename: &str, data: &[u8]) -> Result<Vec<ExtractedNzbEntry>> {
    let decoder = BzDecoder::new(data);
    let out =
        read_bounded_nzb_stream(decoder, MAX_NZB_DECOMPRESSED_BYTES).map_err(|e| match e {
            NzbError::Archive(msg) => {
                NzbError::Archive(format!("Corrupt bzip2 container '{filename}': {msg}"))
            }
            other => other,
        })?;
    let inner_name = strip_container_suffix(filename, &[".bz2"]);
    Ok(vec![ExtractedNzbEntry {
        name: inner_name,
        bytes: out,
    }])
}

fn extract_zip_container(filename: &str, data: &[u8]) -> Result<Vec<ExtractedNzbEntry>> {
    let cursor = std::io::Cursor::new(data);
    let mut archive = zip::ZipArchive::new(cursor)
        .map_err(|e| NzbError::Archive(format!("Corrupt ZIP container '{filename}': {e}")))?;
    let mut results = Vec::new();
    let mut remaining_budget = MAX_NZB_DECOMPRESSED_BYTES;
    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| NzbError::Archive(format!("ZIP entry error: {e}")))?;
        if entry.is_dir() {
            continue;
        }
        let ename = crate::archive::zip_member_name(&entry)?.into_owned();
        let elower = ename.to_ascii_lowercase();
        if elower.ends_with(".nfo") {
            continue;
        }
        if elower.ends_with(".nzb") {
            let mut header = [0; 4];
            let length = entry.size().min(4) as usize;
            entry
                .read_exact(&mut header[..length])
                .map_err(|e| NzbError::Archive(format!("ZIP read error on '{ename}': {e}")))?;
            if crate::archive::is_appledouble(&ename, &header[..length]) {
                continue;
            }
            if entry.size() > remaining_budget as u64 {
                return Err(NzbError::Parse(format!(
                    "Decompressed NZB exceeds maximum allowed size ({MAX_NZB_DECOMPRESSED_BYTES} bytes)"
                )));
            }
            let buf = read_bounded_nzb_stream(header[..length].chain(entry), remaining_budget)
                .map_err(|e| match e {
                    NzbError::Archive(msg) => {
                        NzbError::Archive(format!("ZIP read error on '{ename}': {msg}"))
                    }
                    other => other,
                })?;
            remaining_budget = remaining_budget.saturating_sub(buf.len());
            let base = ename
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or(&ename)
                .to_string();
            results.push(ExtractedNzbEntry {
                name: base,
                bytes: buf,
            });
        }
    }
    if results.is_empty() {
        return Err(NzbError::Archive(format!(
            "ZIP container '{filename}' contains no .nzb files"
        )));
    }
    Ok(results)
}

fn extract_7z_container(filename: &str, data: &[u8]) -> Result<Vec<ExtractedNzbEntry>> {
    let mut results = Vec::new();
    let mut remaining_budget = MAX_NZB_DECOMPRESSED_BYTES;
    let mut bound_err: Option<NzbError> = None;
    let cursor = std::io::Cursor::new(data);
    let extract_res = crate::archive::sevenz_reader::visit(
        cursor,
        sevenz_rust2::Password::empty(),
        256 * 1024,
        |entry, reader| {
            if entry.is_directory() {
                return Ok(true);
            }
            let ename = entry.name().to_string();
            let elower = ename.to_ascii_lowercase();
            if elower.ends_with(".nfo") {
                return Ok(true);
            }
            if elower.ends_with(".nzb") {
                let mut header = [0u8; 4];
                let length = entry.size().min(4) as usize;
                reader.read_exact(&mut header[..length])?;
                if crate::archive::is_appledouble(&ename, &header[..length]) {
                    return Ok(true);
                }
                if entry.size() > remaining_budget as u64 {
                    bound_err = Some(NzbError::Parse(format!(
                        "Decompressed NZB exceeds maximum allowed size ({MAX_NZB_DECOMPRESSED_BYTES} bytes)"
                    )));
                    return Err(crate::archive::sevenz_reader::error(
                        "bounded decompression limit",
                    ));
                }
                match read_bounded_nzb_stream(header[..length].chain(reader), remaining_budget) {
                    Ok(buf) => {
                        remaining_budget = remaining_budget.saturating_sub(buf.len());
                        let base = ename
                            .rsplit(['/', '\\'])
                            .next()
                            .unwrap_or(&ename)
                            .to_string();
                        results.push(ExtractedNzbEntry {
                            name: base,
                            bytes: buf,
                        });
                    }
                    Err(e) => {
                        bound_err = Some(e);
                        return Err(crate::archive::sevenz_reader::error(
                            "bounded decompression aborted",
                        ));
                    }
                }
            }
            Ok(true)
        },
    );
    if let Some(e) = bound_err {
        return Err(e);
    }
    extract_res
        .map_err(|e| NzbError::Archive(format!("Corrupt 7z container '{filename}': {e}")))?;
    if results.is_empty() {
        return Err(NzbError::Archive(format!(
            "7z container '{filename}' contains no .nzb files"
        )));
    }
    Ok(results)
}

fn extract_rar_container(filename: &str, data: &[u8]) -> Result<Vec<ExtractedNzbEntry>> {
    use crate::archive::rar::{
        decode_rar_file_payload_ex, parse_any_rar_volume, RarArchiveDecoderState, RarDecodeFailure,
    };

    let info = parse_any_rar_volume(data)?;
    if info.header_encrypted {
        return Err(NzbError::Archive(
            "Encrypted RAR container not supported for NZB auto-import".into(),
        ));
    }

    let is_nzb: Vec<bool> = info
        .chunks
        .iter()
        .map(|ch| ch.filename.to_ascii_lowercase().ends_with(".nzb"))
        .collect();
    if !is_nzb.iter().any(|&b| b) {
        return Err(NzbError::Archive(format!(
            "RAR container '{filename}' contains no .nzb files"
        )));
    }

    // Mark only non-`.nzb` entries that belong to the preceding solid stream of a `.nzb` entry.
    let mut needed_for_solid = vec![false; info.chunks.len()];
    let mut downstream_needs_dict = false;
    for i in (0..info.chunks.len()).rev() {
        if is_nzb[i] {
            downstream_needs_dict = info.chunks[i].is_solid;
        } else if downstream_needs_dict {
            needed_for_solid[i] = true;
            if !info.chunks[i].is_solid {
                downstream_needs_dict = false;
            }
        }
    }

    let mut results = Vec::new();
    let mut remaining_budget = MAX_NZB_DECOMPRESSED_BYTES;
    let mut dec_state = RarArchiveDecoderState::new();

    for (idx, ch) in info.chunks.into_iter().enumerate() {
        if !is_nzb[idx] && !needed_for_solid[idx] {
            continue;
        }
        if ch.unp_unknown || ch.unpacked_size > remaining_budget as u64 {
            return Err(NzbError::Parse(format!(
                "Decompressed NZB exceeds maximum allowed size ({MAX_NZB_DECOMPRESSED_BYTES} bytes)"
            )));
        }
        if ch.split_before || ch.split_after {
            return Err(NzbError::Archive(
                "Split multi-volume RAR container not supported for single-file NZB import".into(),
            ));
        }
        if ch.encrypted {
            return Err(NzbError::Archive(
                "Encrypted RAR container not supported for NZB auto-import".into(),
            ));
        }
        let plain = decode_rar_file_payload_ex(
            ch.is_rar5,
            &ch.data,
            ch.unpacked_size,
            ch.unp_unknown,
            ch.file_crc32,
            ch.has_crc32,
            ch.method,
            ch.unp_ver,
            ch.is_solid,
            ch.use_large_dc,
            ch.dict_size,
            false,
            ch.rar4_salt,
            ch.rar5_crypt.as_ref(),
            None,
            &mut dec_state,
        )
        .map_err(|e| match e {
            RarDecodeFailure::WrongPassword => NzbError::Archive("Encrypted RAR entry".into()),
            RarDecodeFailure::Corrupt(m) | RarDecodeFailure::PartialCorrupt(m) => {
                NzbError::Archive(m)
            }
            RarDecodeFailure::Cancelled => NzbError::Cancelled,
        })?;

        if !is_nzb[idx] {
            remaining_budget = remaining_budget.saturating_sub(plain.len());
            continue;
        }
        if crate::archive::is_appledouble(&ch.filename, &plain[..plain.len().min(4)]) {
            remaining_budget = remaining_budget.saturating_sub(plain.len());
            continue;
        }
        let buf = read_bounded_nzb_stream(std::io::Cursor::new(plain), remaining_budget)?;
        remaining_budget = remaining_budget.saturating_sub(buf.len());
        let base = ch
            .filename
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(&ch.filename)
            .to_string();
        results.push(ExtractedNzbEntry {
            name: base,
            bytes: buf,
        });
    }

    if results.is_empty() {
        return Err(NzbError::Archive(format!(
            "RAR container '{filename}' contains no .nzb files"
        )));
    }
    Ok(results)
}

/// Extract one or more NZB payloads from raw `.nzb`, `.gz`, `.bz2`, `.zip`, `.7z`, or `.rar`.
/// Ignores `.nfo` files inside containers.
pub fn extract_nzbs_from_container(filename: &str, data: &[u8]) -> Result<Vec<ExtractedNzbEntry>> {
    // Check actual magic bytes first so container content wins over misleading extensions.
    if data.starts_with(GZIP_MAGIC) {
        return extract_gzip_container(filename, data);
    }
    if data.starts_with(BZIP2_MAGIC) {
        return extract_bzip2_container(filename, data);
    }
    if data.starts_with(ZIP_MAGIC) {
        return extract_zip_container(filename, data);
    }
    if data.starts_with(SEVENZ_MAGIC) {
        return extract_7z_container(filename, data);
    }
    if data.starts_with(RAR_MAGIC) {
        return extract_rar_container(filename, data);
    }

    let lower = filename.to_ascii_lowercase();
    if lower.ends_with(".gz") || lower.ends_with(".gzip") {
        // Transparent HTTP Content-Encoding decoding can yield plain NZB XML with a `.nzb.gz`
        // filename; avoid double-decompressing already decoded XML while preserving corrupt-gzip
        // errors for non-XML payloads.
        if looks_like_plain_nzb_xml(data) {
            return extract_plain_xml_slice(filename, data, &[".gz", ".gzip"]);
        }
        return extract_gzip_container(filename, data);
    }
    if lower.ends_with(".bz2") {
        if looks_like_plain_nzb_xml(data) {
            return extract_plain_xml_slice(filename, data, &[".bz2"]);
        }
        return extract_bzip2_container(filename, data);
    }
    if lower.ends_with(".zip") {
        return extract_zip_container(filename, data);
    }
    if lower.ends_with(".7z") {
        return extract_7z_container(filename, data);
    }
    if lower.ends_with(".rar") {
        return extract_rar_container(filename, data);
    }

    // Raw NZB
    Ok(vec![ExtractedNzbEntry {
        name: filename.to_string(),
        bytes: data.to_vec(),
    }])
}

/// Owned variant of [`extract_nzbs_from_container`] that moves raw `.nzb` bytes directly
/// without allocating a second copy on large uploads.
pub fn extract_nzbs_from_container_owned(
    filename: &str,
    data: Vec<u8>,
) -> Result<Vec<ExtractedNzbEntry>> {
    if has_container_magic(&data) {
        return extract_nzbs_from_container(filename, &data);
    }
    let lower = filename.to_ascii_lowercase();
    if lower.ends_with(".gz") || lower.ends_with(".gzip") {
        if looks_like_plain_nzb_xml(&data) {
            return extract_plain_xml_owned(filename, data, &[".gz", ".gzip"]);
        }
        return extract_gzip_container(filename, &data);
    }
    if lower.ends_with(".bz2") {
        if looks_like_plain_nzb_xml(&data) {
            return extract_plain_xml_owned(filename, data, &[".bz2"]);
        }
        return extract_bzip2_container(filename, &data);
    }
    if lower.ends_with(".zip") || lower.ends_with(".7z") || lower.ends_with(".rar") {
        return extract_nzbs_from_container(filename, &data);
    }
    Ok(vec![ExtractedNzbEntry {
        name: filename.to_string(),
        bytes: data,
    }])
}
