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

/// Extract one or more NZB payloads from raw `.nzb`, `.gz`, `.bz2`, `.zip`, `.7z`, or `.rar`.
/// Ignores `.nfo` files inside containers.
pub fn extract_nzbs_from_container(filename: &str, data: &[u8]) -> Result<Vec<ExtractedNzbEntry>> {
    let lower = filename.to_ascii_lowercase();

    // Detect by magic bytes first, then by extension
    if data.starts_with(&[0x1F, 0x8B]) || lower.ends_with(".gz") || lower.ends_with(".gzip") {
        let decoder = GzDecoder::new(data);
        let out =
            read_bounded_nzb_stream(decoder, MAX_NZB_DECOMPRESSED_BYTES).map_err(|e| match e {
                NzbError::Archive(msg) => {
                    NzbError::Archive(format!("Corrupt gzip container '{filename}': {msg}"))
                }
                other => other,
            })?;
        let inner_name = filename
            .strip_suffix(".gz")
            .or_else(|| filename.strip_suffix(".GZ"))
            .unwrap_or("archive.nzb")
            .to_string();
        return Ok(vec![ExtractedNzbEntry {
            name: inner_name,
            bytes: out,
        }]);
    }

    if data.starts_with(b"BZh") || lower.ends_with(".bz2") {
        let decoder = BzDecoder::new(data);
        let out =
            read_bounded_nzb_stream(decoder, MAX_NZB_DECOMPRESSED_BYTES).map_err(|e| match e {
                NzbError::Archive(msg) => {
                    NzbError::Archive(format!("Corrupt bzip2 container '{filename}': {msg}"))
                }
                other => other,
            })?;
        let inner_name = filename
            .strip_suffix(".bz2")
            .or_else(|| filename.strip_suffix(".BZ2"))
            .unwrap_or("archive.nzb")
            .to_string();
        return Ok(vec![ExtractedNzbEntry {
            name: inner_name,
            bytes: out,
        }]);
    }

    if data.starts_with(&[0x50, 0x4B, 0x03, 0x04]) || lower.ends_with(".zip") {
        let cursor = std::io::Cursor::new(data);
        let mut archive = zip::ZipArchive::new(cursor)
            .map_err(|e| NzbError::Archive(format!("Corrupt ZIP container '{filename}': {e}")))?;
        let mut results = Vec::new();
        let mut remaining_budget = MAX_NZB_DECOMPRESSED_BYTES;
        for i in 0..archive.len() {
            let entry = archive
                .by_index(i)
                .map_err(|e| NzbError::Archive(format!("ZIP entry error: {e}")))?;
            if entry.is_dir() {
                continue;
            }
            let ename = entry.name().to_string();
            let elower = ename.to_ascii_lowercase();
            if elower.ends_with(".nfo") {
                continue;
            }
            if elower.ends_with(".nzb") {
                if entry.size() > remaining_budget as u64 {
                    return Err(NzbError::Parse(format!(
                        "Decompressed NZB exceeds maximum allowed size ({MAX_NZB_DECOMPRESSED_BYTES} bytes)"
                    )));
                }
                let buf =
                    read_bounded_nzb_stream(entry, remaining_budget).map_err(|e| match e {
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
        return Ok(results);
    }

    if data.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) || lower.ends_with(".7z") {
        let mut results = Vec::new();
        let mut remaining_budget = MAX_NZB_DECOMPRESSED_BYTES;
        let mut bound_err: Option<NzbError> = None;
        let cursor = std::io::Cursor::new(data);
        let extract_res = sevenz_rust::decompress_with_extract_fn(
            cursor,
            std::path::Path::new("."),
            |entry, reader, _| {
                if entry.is_directory() {
                    return Ok(true);
                }
                let ename = entry.name().to_string();
                let elower = ename.to_ascii_lowercase();
                if elower.ends_with(".nfo") {
                    return Ok(true);
                }
                if elower.ends_with(".nzb") {
                    if entry.size() > remaining_budget as u64 {
                        bound_err = Some(NzbError::Parse(format!(
                            "Decompressed NZB exceeds maximum allowed size ({MAX_NZB_DECOMPRESSED_BYTES} bytes)"
                        )));
                        return Err(sevenz_rust::Error::other("bounded decompression limit"));
                    }
                    match read_bounded_nzb_stream(reader, remaining_budget) {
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
                            return Err(sevenz_rust::Error::other("bounded decompression aborted"));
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
        return Ok(results);
    }

    if data.starts_with(b"Rar!\x1a\x07") || lower.ends_with(".rar") {
        let entries = crate::archive::read_rar_stored_entries(data)?;
        let mut results = Vec::new();
        for (ename, ebytes) in entries {
            let elower = ename.to_ascii_lowercase();
            if elower.ends_with(".nfo") {
                continue;
            }
            if elower.ends_with(".nzb") {
                let base = ename
                    .rsplit(['/', '\\'])
                    .next()
                    .unwrap_or(&ename)
                    .to_string();
                results.push(ExtractedNzbEntry {
                    name: base,
                    bytes: ebytes,
                });
            }
        }
        if results.is_empty() {
            return Err(NzbError::Archive(format!(
                "RAR container '{filename}' contains no .nzb files"
            )));
        }
        return Ok(results);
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
    let lower = filename.to_ascii_lowercase();
    let is_container = data.starts_with(&[0x1f, 0x8b])
        || lower.ends_with(".gz")
        || data.starts_with(b"BZh")
        || lower.ends_with(".bz2")
        || data.starts_with(&[0x50, 0x4B, 0x03, 0x04])
        || lower.ends_with(".zip")
        || data.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C])
        || lower.ends_with(".7z")
        || data.starts_with(b"Rar!\x1a\x07")
        || lower.ends_with(".rar");
    if is_container {
        extract_nzbs_from_container(filename, &data)
    } else {
        Ok(vec![ExtractedNzbEntry {
            name: filename.to_string(),
            bytes: data,
        }])
    }
}
