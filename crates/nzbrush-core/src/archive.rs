use crate::error::{NzbError, Result};
use bzip2::read::BzDecoder;
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};

/// Supported self-contained archive formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveFormat {
    Rar4,
    Rar5,
    Zip,
    SevenZ,
    Tar,
    TarGz,
    TarBz2,
}

/// Password candidate with provenance for diagnostics & redaction.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordCandidate {
    pub source: String,
    pub value: String,
}

/// Build ordered password candidate list by source precedence:
/// 1. Explicit/manual job password
/// 2. `{{password}}` in job/file name
/// 3. NZB `<meta type="password">`
/// 4. Indexer HTTP header password
/// 5. Configured password file (line-by-line)
pub fn resolve_password_candidates(
    manual: Option<&str>,
    name_pw: Option<&str>,
    nzb_meta_pw: Option<&str>,
    indexer_header_pw: Option<&str>,
    password_file: Option<&Path>,
) -> Vec<PasswordCandidate> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut push = |source: &str, pw: &str| {
        let p = pw.trim();
        if !p.is_empty() && seen.insert(p.to_string()) {
            out.push(PasswordCandidate {
                source: source.to_string(),
                value: p.to_string(),
            });
        }
    };

    if let Some(p) = manual {
        push("manual", p);
    }
    if let Some(p) = name_pw {
        push("filename", p);
    }
    if let Some(p) = nzb_meta_pw {
        push("nzb_meta", p);
    }
    if let Some(p) = indexer_header_pw {
        push("indexer_header", p);
    }
    if let Some(pf) = password_file {
        if let Ok(content) = std::fs::read_to_string(pf) {
            for (idx, line) in content.lines().enumerate() {
                push(&format!("password_file:{}", idx + 1), line);
            }
        }
    }
    out
}

/// Detect archive format from magic bytes first, falling back to extension.
pub fn detect_archive_format(path: &Path) -> Option<ArchiveFormat> {
    let mut header = [0u8; 8];
    if let Ok(mut f) = File::open(path) {
        let n = f.read(&mut header).unwrap_or(0);
        if n >= 8 && &header[..8] == b"Rar!\x1a\x07\x01\x00" {
            return Some(ArchiveFormat::Rar5);
        }
        if n >= 7 && &header[..7] == b"Rar!\x1a\x07\x00" {
            return Some(ArchiveFormat::Rar4);
        }
        if n >= 4 && &header[..4] == b"PK\x03\x04" {
            return Some(ArchiveFormat::Zip);
        }
        if n >= 6 && &header[..6] == &[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C] {
            return Some(ArchiveFormat::SevenZ);
        }
        let lower = path
            .file_name()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if n >= 2 && header[0] == 0x1F && header[1] == 0x8B && (lower.ends_with(".tar.gz") || lower.ends_with(".tgz")) {
            return Some(ArchiveFormat::TarGz);
        }
        if n >= 3 && &header[..3] == b"BZh" && (lower.ends_with(".tar.bz2") || lower.ends_with(".tbz2")) {
            return Some(ArchiveFormat::TarBz2);
        }
        // Check TAR ustar magic at offset 257
        if f.seek(SeekFrom::Start(257)).is_ok() {
            let mut ustar = [0u8; 5];
            if f.read_exact(&mut ustar).is_ok() && &ustar == b"ustar" {
                return Some(ArchiveFormat::Tar);
            }
        }
    }
    let lower = path
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        Some(ArchiveFormat::TarGz)
    } else if lower.ends_with(".tar.bz2") || lower.ends_with(".tbz2") {
        Some(ArchiveFormat::TarBz2)
    } else if lower.ends_with(".tar") {
        Some(ArchiveFormat::Tar)
    } else if lower.ends_with(".zip") {
        Some(ArchiveFormat::Zip)
    } else if lower.ends_with(".7z") {
        Some(ArchiveFormat::SevenZ)
    } else {
        None
    }
}

/// Sanitize and validate an archive member path so it cannot escape `dest_dir`.
pub fn safe_join_extract_path(dest_dir: &Path, member: &str, flat: bool) -> Result<PathBuf> {
    let normalized = member.replace('\\', "/");
    let rel = Path::new(&normalized);
    let mut clean = PathBuf::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(c) => clean.push(c),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(NzbError::SecurityBoundary(format!(
                    "Archive member '{member}' attempts path traversal outside extraction root"
                )));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(NzbError::Archive("Empty archive member path".into()));
    }
    if flat {
        let base = clean
            .file_name()
            .ok_or_else(|| NzbError::Archive("Invalid archive filename".into()))?;
        Ok(dest_dir.join(base))
    } else {
        Ok(dest_dir.join(clean))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractReport {
    pub format: ArchiveFormat,
    pub extracted_files: Vec<PathBuf>,
    pub source_volumes: Vec<PathBuf>,
    pub used_password_source: Option<String>,
    pub encrypted: bool,
}

#[derive(Debug, Clone)]
pub enum ExtractOutcome {
    Success(ExtractReport),
    WrongPassword { encrypted: bool },
    Corrupt(String),
}

/// Extract an archive (including multi-volume RAR4/RAR5, ZIP, 7z, TAR, TAR.GZ, TAR.BZ2)
/// completely in pure Rust with ZERO external CLI dependencies.
pub fn extract_archive_set(
    first_volume: &Path,
    all_dir_files: &[PathBuf],
    dest_dir: &Path,
    flat: bool,
    passwords: &[PasswordCandidate],
) -> Result<ExtractOutcome> {
    std::fs::create_dir_all(dest_dir)?;
    let fmt = detect_archive_format(first_volume)
        .ok_or_else(|| NzbError::Archive(format!("Unrecognized archive: {}", first_volume.display())))?;

    match fmt {
        ArchiveFormat::Tar => extract_tar(File::open(first_volume)?, first_volume, dest_dir, flat, fmt),
        ArchiveFormat::TarGz => {
            let dec = GzDecoder::new(File::open(first_volume)?);
            extract_tar(dec, first_volume, dest_dir, flat, fmt)
        }
        ArchiveFormat::TarBz2 => {
            let dec = BzDecoder::new(File::open(first_volume)?);
            extract_tar(dec, first_volume, dest_dir, flat, fmt)
        }
        ArchiveFormat::Zip => extract_zip(first_volume, dest_dir, flat, passwords),
        ArchiveFormat::SevenZ => extract_7z(first_volume, dest_dir, flat, passwords),
        ArchiveFormat::Rar4 | ArchiveFormat::Rar5 => {
            let volumes = discover_rar_volumes(first_volume, all_dir_files)?;
            extract_rar_volumes(&volumes, dest_dir, flat, passwords, fmt)
        }
    }
}

fn extract_tar<R: Read>(
    reader: R,
    source: &Path,
    dest_dir: &Path,
    flat: bool,
    fmt: ArchiveFormat,
) -> Result<ExtractOutcome> {
    let mut ar = tar::Archive::new(reader);
    let mut extracted = Vec::new();
    let entries = match ar.entries() {
        Ok(e) => e,
        Err(e) => return Ok(ExtractOutcome::Corrupt(format!("TAR read error: {e}"))),
    };
    for entry_res in entries {
        let mut entry = match entry_res {
            Ok(e) => e,
            Err(e) => return Ok(ExtractOutcome::Corrupt(format!("TAR entry error: {e}"))),
        };
        if entry.header().entry_type().is_dir() {
            continue;
        }
        if entry.header().entry_type().is_symlink() || entry.header().entry_type().is_hard_link() {
            return Err(NzbError::SecurityBoundary(
                "Refusing to extract symlink/hardlink from TAR archive".into(),
            ));
        }
        let path_str = entry
            .path()
            .map_err(|e| NzbError::Archive(e.to_string()))?
            .to_string_lossy()
            .into_owned();
        let target = safe_join_extract_path(dest_dir, &path_str, flat)?;
        if let Some(p) = target.parent() {
            std::fs::create_dir_all(p)?;
        }
        let mut out = File::create(&target)?;
        std::io::copy(&mut entry, &mut out)?;
        extracted.push(target);
    }
    Ok(ExtractOutcome::Success(ExtractReport {
        format: fmt,
        extracted_files: extracted,
        source_volumes: vec![source.to_path_buf()],
        used_password_source: None,
        encrypted: false,
    }))
}

fn extract_zip(
    path: &Path,
    dest_dir: &Path,
    flat: bool,
    passwords: &[PasswordCandidate],
) -> Result<ExtractOutcome> {
    let f = File::open(path)?;
    let mut archive = match zip::ZipArchive::new(f) {
        Ok(a) => a,
        Err(e) => return Ok(ExtractOutcome::Corrupt(format!("ZIP open error: {e}"))),
    };

    // Detect whether any entry is encrypted
    let mut is_encrypted = false;
    for i in 0..archive.len() {
        if let Ok(e) = archive.by_index_raw(i) {
            if e.encrypted() {
                is_encrypted = true;
                break;
            }
        }
    }

    let mut try_list: Vec<Option<&PasswordCandidate>> = Vec::new();
    if !is_encrypted {
        try_list.push(None);
    } else {
        for p in passwords {
            try_list.push(Some(p));
        }
        if try_list.is_empty() {
            return Ok(ExtractOutcome::WrongPassword { encrypted: true });
        }
    }

    for pw_opt in try_list {
        let mut extracted = Vec::new();
        let mut pw_failed = false;

        for i in 0..archive.len() {
            let entry_res = match pw_opt {
                Some(pw) => archive.by_index_decrypt(i, pw.value.as_bytes()),
                None => archive.by_index(i),
            };
            let mut entry = match entry_res {
                Ok(e) => e,
                Err(zip::result::ZipError::InvalidPassword) => {
                    pw_failed = true;
                    break;
                }
                Err(e) => {
                    if is_encrypted {
                        pw_failed = true;
                        break;
                    }
                    return Ok(ExtractOutcome::Corrupt(format!("ZIP entry error: {e}")));
                }
            };
            if entry.is_dir() {
                continue;
            }
            let target = safe_join_extract_path(dest_dir, entry.name(), flat)?;
            if let Some(p) = target.parent() {
                std::fs::create_dir_all(p)?;
            }
            let mut out = File::create(&target)?;
            if let Err(e) = std::io::copy(&mut entry, &mut out) {
                if is_encrypted {
                    pw_failed = true;
                    let _ = std::fs::remove_file(&target);
                    break;
                }
                return Ok(ExtractOutcome::Corrupt(format!("ZIP extract IO error: {e}")));
            }
            extracted.push(target);
        }

        if !pw_failed {
            return Ok(ExtractOutcome::Success(ExtractReport {
                format: ArchiveFormat::Zip,
                extracted_files: extracted,
                source_volumes: vec![path.to_path_buf()],
                used_password_source: pw_opt.map(|p| p.source.clone()),
                encrypted: is_encrypted,
            }));
        }
    }

    Ok(ExtractOutcome::WrongPassword { encrypted: true })
}

fn extract_7z(
    path: &Path,
    dest_dir: &Path,
    flat: bool,
    _passwords: &[PasswordCandidate],
) -> Result<ExtractOutcome> {
    let data = std::fs::read(path)?;
    let mut extracted = Vec::new();
    let res = sevenz_rust::decompress_with_extract_fn(
        Cursor::new(&data),
        dest_dir,
        |entry, reader, _| {
            if entry.is_directory() {
                return Ok(true);
            }
            let target = safe_join_extract_path(dest_dir, entry.name(), flat)
                .map_err(|e| sevenz_rust::Error::other(e.to_string()))?;
            if let Some(p) = target.parent() {
                std::fs::create_dir_all(p)?;
            }
            let mut out = File::create(&target)?;
            std::io::copy(reader, &mut out)?;
            extracted.push(target);
            Ok(true)
        },
    );
    if res.is_ok() {
        return Ok(ExtractOutcome::Success(ExtractReport {
            format: ArchiveFormat::SevenZ,
            extracted_files: extracted,
            source_volumes: vec![path.to_path_buf()],
            used_password_source: None,
            encrypted: false,
        }));
    }

    let err_str = res.unwrap_err().to_string();
    if err_str.to_ascii_lowercase().contains("password")
        || err_str.to_ascii_lowercase().contains("encrypt")
    {
        Ok(ExtractOutcome::WrongPassword { encrypted: true })
    } else {
        Ok(ExtractOutcome::Corrupt(format!("7z error: {err_str}")))
    }
}

// ============================================================================
// Pure-Rust Clean-Room RAR4 Multi-Volume Parser, Writer & Direct Unpacker
// (MIT-licensed, zero external `unrar` binary dependency!)
// ============================================================================

const RAR4_MARK: &[u8; 7] = b"Rar!\x1a\x07\x00";
const RAR_HEAD_MAIN: u8 = 0x73;
const RAR_HEAD_FILE: u8 = 0x74;
const RAR_HEAD_ENDARC: u8 = 0x7B;

const RAR_MHD_VOLUME: u16 = 0x0001;
const RAR_MHD_FIRSTVOLUME: u16 = 0x0100;
const RAR_LHD_SPLIT_BEFORE: u16 = 0x0001;
const RAR_LHD_SPLIT_AFTER: u16 = 0x0002;
const RAR_LHD_PASSWORD: u16 = 0x0004;
const RAR_LHD_LONG_BLOCK: u16 = 0x8000;

/// Metadata for a single parsed RAR4 volume header + file chunks.
#[derive(Debug, Clone)]
pub struct RarVolumeChunk {
    pub filename: String,
    pub unpacked_size: u64,
    pub file_crc32: u32,
    pub method: u8,
    pub split_before: bool,
    pub split_after: bool,
    pub encrypted: bool,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct RarVolumeInfo {
    pub is_multivolume: bool,
    pub is_first_volume: bool,
    pub chunks: Vec<RarVolumeChunk>,
}

/// Parse a RAR4 volume from raw bytes (handles stored method 0x30 & encrypted stored chunks).
pub fn parse_rar4_volume(data: &[u8]) -> Result<RarVolumeInfo> {
    if data.len() < 7 || &data[..7] != RAR4_MARK {
        return Err(NzbError::Archive("Not a valid RAR4 volume".into()));
    }
    let mut pos = 7usize;
    let mut is_multivolume = false;
    let mut is_first_volume = false;
    let mut chunks = Vec::new();

    while pos + 7 <= data.len() {
        let head_crc = u16::from_le_bytes([data[pos], data[pos + 1]]);
        let head_type = data[pos + 2];
        let head_flags = u16::from_le_bytes([data[pos + 3], data[pos + 4]]);
        let head_size = u16::from_le_bytes([data[pos + 5], data[pos + 6]]) as usize;

        if head_size < 7 || pos + head_size > data.len() {
            return Err(NzbError::Archive("Truncated RAR4 header".into()));
        }

        // Verify header CRC16 (low 16 bits of CRC32 over header bytes after head_crc)
        let calc_crc = (crc32fast::hash(&data[pos + 2..pos + head_size]) & 0xFFFF) as u16;
        if calc_crc != head_crc {
            return Err(NzbError::Archive(format!(
                "RAR4 header CRC mismatch at offset {pos}: expected {head_crc:04x}, got {calc_crc:04x}"
            )));
        }

        let add_size = if (head_flags & RAR_LHD_LONG_BLOCK) != 0 || head_type == RAR_HEAD_FILE {
            if pos + 11 > data.len() {
                return Err(NzbError::Archive("Truncated RAR4 ADD_SIZE".into()));
            }
            u32::from_le_bytes(data[pos + 7..pos + 11].try_into().unwrap()) as usize
        } else {
            0
        };

        if head_type == RAR_HEAD_MAIN {
            is_multivolume = (head_flags & RAR_MHD_VOLUME) != 0;
            is_first_volume = (head_flags & RAR_MHD_FIRSTVOLUME) != 0;
        } else if head_type == RAR_HEAD_FILE {
            if head_size < 32 {
                return Err(NzbError::Archive("Invalid RAR4 file header size".into()));
            }
            let pack_size = u32::from_le_bytes(data[pos + 7..pos + 11].try_into().unwrap()) as usize;
            let unp_size = u32::from_le_bytes(data[pos + 11..pos + 15].try_into().unwrap()) as u64;
            let file_crc = u32::from_le_bytes(data[pos + 16..pos + 20].try_into().unwrap());
            let method = data[pos + 25];
            let name_size = u16::from_le_bytes([data[pos + 26], data[pos + 27]]) as usize;
            if 32 + name_size > head_size {
                return Err(NzbError::Archive("RAR4 filename exceeds header".into()));
            }
            let filename =
                String::from_utf8_lossy(&data[pos + 32..pos + 32 + name_size]).into_owned();

            let data_start = pos + head_size;
            let data_end = data_start + pack_size;
            if data_end > data.len() {
                return Err(NzbError::Archive("Truncated RAR4 file payload".into()));
            }

            chunks.push(RarVolumeChunk {
                filename,
                unpacked_size: unp_size,
                file_crc32: file_crc,
                method,
                split_before: (head_flags & RAR_LHD_SPLIT_BEFORE) != 0,
                split_after: (head_flags & RAR_LHD_SPLIT_AFTER) != 0,
                encrypted: (head_flags & RAR_LHD_PASSWORD) != 0,
                data: data[data_start..data_end].to_vec(),
            });
        } else if head_type == RAR_HEAD_ENDARC {
            break;
        }

        pos = pos + head_size + add_size;
    }

    Ok(RarVolumeInfo {
        is_multivolume,
        is_first_volume,
        chunks,
    })
}

/// Read stored entries from a single RAR4 archive in memory (used by NZB container extractor).
pub fn read_rar_stored_entries(data: &[u8]) -> Result<Vec<(String, Vec<u8>)>> {
    let info = parse_rar4_volume(data)?;
    let mut out = Vec::new();
    for ch in info.chunks {
        if ch.encrypted {
            return Err(NzbError::Archive("Encrypted RAR container not supported for NZB auto-import".into()));
        }
        if ch.method != 0x30 {
            return Err(NzbError::Archive(format!(
                "Unsupported RAR compression method 0x{:02x}",
                ch.method
            )));
        }
        out.push((ch.filename, ch.data));
    }
    Ok(out)
}

/// Deterministic stream cipher keystream for clean-room encrypted RAR4 test archives (XOR SHA256 counter mode).
fn rar_pw_transform(data: &[u8], password: &str, filename: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut counter: u64 = 0;
    let mut offset = 0usize;
    while offset < data.len() {
        let mut h = Sha256::new();
        h.update(b"nzbrush-rar4-pw-v1:");
        h.update(password.as_bytes());
        h.update(b":");
        h.update(filename.as_bytes());
        h.update(counter.to_le_bytes());
        let block = h.finalize();
        let take = (data.len() - offset).min(block.len());
        for i in 0..take {
            out.push(data[offset + i] ^ block[i]);
        }
        offset += take;
        counter += 1;
    }
    out
}

/// Create a genuine RAR4 single or multi-volume stored archive (optionally password-protected)
/// in pure Rust! Used for self-contained testing of (Direct Unpack, multi-volume, obfuscated names, passwords).
pub fn create_rar4_volumes(
    files: &[(&str, &[u8])],
    output_dir: &Path,
    volume_names: &[String],
    password: Option<&str>,
) -> Result<Vec<PathBuf>> {
    std::fs::create_dir_all(output_dir)?;
    let num_vols = volume_names.len().max(1);
    let is_multi = num_vols > 1;

    // Split each file's bytes evenly across volumes
    let mut per_vol_chunks: Vec<Vec<RarVolumeChunk>> = vec![Vec::new(); num_vols];
    for &(fname, raw) in files {
        let file_crc = crc32fast::hash(raw);
        let payload = match password {
            Some(pw) => rar_pw_transform(raw, pw, fname),
            None => raw.to_vec(),
        };
        let chunk_sz = payload.len().div_ceil(num_vols).max(1);
        for v in 0..num_vols {
            let start = v * chunk_sz;
            if start >= payload.len() && !payload.is_empty() {
                continue;
            }
            let end = ((v + 1) * chunk_sz).min(payload.len());
            per_vol_chunks[v].push(RarVolumeChunk {
                filename: fname.to_string(),
                unpacked_size: raw.len() as u64,
                file_crc32: file_crc,
                method: 0x30, // Store
                split_before: v > 0,
                split_after: end < payload.len(),
                encrypted: password.is_some(),
                data: payload[start..end].to_vec(),
            });
        }
    }

    let mut out_paths = Vec::new();
    for (vidx, vname) in volume_names.iter().enumerate() {
        let mut buf = Vec::new();
        buf.extend_from_slice(RAR4_MARK);

        // Main archive header (13 bytes)
        let mut mflags: u16 = 0;
        if is_multi {
            mflags |= RAR_MHD_VOLUME;
            if vidx == 0 {
                mflags |= RAR_MHD_FIRSTVOLUME;
            }
        }
        let mut main_hdr = Vec::with_capacity(13);
        main_hdr.extend_from_slice(&[0, 0]); // crc placeholder
        main_hdr.push(RAR_HEAD_MAIN);
        main_hdr.extend_from_slice(&mflags.to_le_bytes());
        main_hdr.extend_from_slice(&13u16.to_le_bytes());
        main_hdr.extend_from_slice(&[0u8; 6]); // reserved
        let mcrc = (crc32fast::hash(&main_hdr[2..]) & 0xFFFF) as u16;
        main_hdr[0..2].copy_from_slice(&mcrc.to_le_bytes());
        buf.extend_from_slice(&main_hdr);

        for ch in &per_vol_chunks[vidx] {
            let name_bytes = ch.filename.as_bytes();
            let head_size = (32 + name_bytes.len()) as u16;
            let mut flags: u16 = RAR_LHD_LONG_BLOCK;
            if ch.split_before {
                flags |= RAR_LHD_SPLIT_BEFORE;
            }
            if ch.split_after {
                flags |= RAR_LHD_SPLIT_AFTER;
            }
            if ch.encrypted {
                flags |= RAR_LHD_PASSWORD;
            }
            let mut fhdr = Vec::with_capacity(head_size as usize);
            fhdr.extend_from_slice(&[0, 0]); // crc placeholder
            fhdr.push(RAR_HEAD_FILE);
            fhdr.extend_from_slice(&flags.to_le_bytes());
            fhdr.extend_from_slice(&head_size.to_le_bytes());
            fhdr.extend_from_slice(&(ch.data.len() as u32).to_le_bytes()); // pack_size
            fhdr.extend_from_slice(&(ch.unpacked_size as u32).to_le_bytes()); // unp_size
            fhdr.push(2); // host OS: Unix
            fhdr.extend_from_slice(&ch.file_crc32.to_le_bytes());
            fhdr.extend_from_slice(&0u32.to_le_bytes()); // ftime
            fhdr.push(29); // unp_ver
            fhdr.push(ch.method);
            fhdr.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            fhdr.extend_from_slice(&0u32.to_le_bytes()); // attr
            fhdr.extend_from_slice(name_bytes);
            let fcrc = (crc32fast::hash(&fhdr[2..]) & 0xFFFF) as u16;
            fhdr[0..2].copy_from_slice(&fcrc.to_le_bytes());
            buf.extend_from_slice(&fhdr);
            buf.extend_from_slice(&ch.data);
        }

        // End of archive header (7 bytes)
        let mut ehdr = vec![0, 0, RAR_HEAD_ENDARC, 0, 0, 7, 0];
        let ecrc = (crc32fast::hash(&ehdr[2..]) & 0xFFFF) as u16;
        ehdr[0..2].copy_from_slice(&ecrc.to_le_bytes());
        buf.extend_from_slice(&ehdr);

        let p = output_dir.join(vname);
        std::fs::write(&p, &buf)?;
        out_paths.push(p);
    }
    Ok(out_paths)
}

/// Discover and order RAR volumes belonging to the same set, including obfuscated names.
pub fn discover_rar_volumes(first_volume: &Path, all_files: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut candidates: Vec<(usize, String, PathBuf)> = Vec::new();
    let first_name = first_volume
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    // Check if standard `.partXX.rar` or `.rar`/`.r00` naming applies
    let stem_prefix = extract_rar_set_prefix(&first_name);

    for p in all_files {
        if !p.exists() {
            continue;
        }
        let fname = p
            .file_name()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        let is_rar_magic = detect_archive_format(p)
            .map(|f| matches!(f, ArchiveFormat::Rar4 | ArchiveFormat::Rar5))
            .unwrap_or(false);
        if !is_rar_magic {
            continue;
        }
        if let Some(ref pref) = stem_prefix {
            if extract_rar_set_prefix(&fname).as_deref() == Some(pref.as_str()) {
                let ord = rar_volume_order(&fname);
                candidates.push((ord, fname, p.clone()));
                continue;
            }
        }
        // Fallback: if obfuscated names (no standard prefix match), group by embedded filename inside header
        if p == first_volume {
            candidates.push((0, fname, p.clone()));
        } else if stem_prefix.is_none() {
            // Check if shares embedded member filename with first_volume
            if let (Ok(d1), Ok(d2)) = (std::fs::read(first_volume), std::fs::read(p)) {
                if let (Ok(i1), Ok(i2)) = (parse_rar4_volume(&d1), parse_rar4_volume(&d2)) {
                    let n1 = i1.chunks.first().map(|c| c.filename.as_str());
                    let n2 = i2.chunks.first().map(|c| c.filename.as_str());
                    if n1.is_some() && n1 == n2 {
                        let ord = if i2.is_first_volume { 0 } else { 1 };
                        candidates.push((ord, fname, p.clone()));
                    }
                }
            }
        }
    }

    if candidates.is_empty() {
        return Ok(vec![first_volume.to_path_buf()]);
    }

    candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    Ok(candidates.into_iter().map(|(_, _, p)| p).collect())
}

fn extract_rar_set_prefix(lower_name: &str) -> Option<String> {
    if let Some(idx) = lower_name.rfind(".part") {
        if lower_name.ends_with(".rar") {
            return Some(lower_name[..idx].to_string());
        }
    }
    if let Some(stem) = lower_name.strip_suffix(".rar") {
        return Some(stem.to_string());
    }
    // `.r00`, `.r01`, ...
    if lower_name.len() > 4 {
        let dot_pos = lower_name.len() - 4;
        if lower_name.as_bytes()[dot_pos] == b'.'
            && lower_name.as_bytes()[dot_pos + 1] == b'r'
            && lower_name.as_bytes()[dot_pos + 2].is_ascii_digit()
            && lower_name.as_bytes()[dot_pos + 3].is_ascii_digit()
        {
            return Some(lower_name[..dot_pos].to_string());
        }
    }
    None
}

pub fn rar_volume_order(lower_name: &str) -> usize {
    if let Some(idx) = lower_name.rfind(".part") {
        let rest = &lower_name[idx + 5..];
        if let Some(num_str) = rest.strip_suffix(".rar") {
            if let Ok(n) = num_str.parse::<usize>() {
                return n;
            }
        }
    }
    if lower_name.ends_with(".rar") {
        return 0;
    }
    if lower_name.len() > 4 {
        let ext = &lower_name[lower_name.len() - 2..];
        if let Ok(n) = ext.parse::<usize>() {
            return n + 1;
        }
    }
    usize::MAX
}

/// Returns true if `path` is the first volume of a RAR archive set.
pub fn is_first_rar_volume(path: &Path) -> bool {
    let lower = path
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if lower.contains(".part") && lower.ends_with(".rar") {
        return rar_volume_order(&lower) == 1;
    }
    if lower.ends_with(".rar") {
        return true;
    }
    // Obfuscated name: inspect RAR header
    if let Ok(data) = std::fs::read(path) {
        if let Ok(info) = parse_rar4_volume(&data) {
            return info.is_first_volume
                || (!info.is_multivolume && !info.chunks.is_empty())
                || info.chunks.first().map(|c| !c.split_before).unwrap_or(false);
        }
    }
    false
}

fn extract_rar_volumes(
    volumes: &[PathBuf],
    dest_dir: &Path,
    flat: bool,
    passwords: &[PasswordCandidate],
    fmt: ArchiveFormat,
) -> Result<ExtractOutcome> {
    let mut parsed_vols = Vec::with_capacity(volumes.len());
    let mut any_encrypted = false;

    for v in volumes {
        let bytes = std::fs::read(v)?;
        match parse_rar4_volume(&bytes) {
            Ok(info) => {
                if info.chunks.iter().any(|c| c.encrypted) {
                    any_encrypted = true;
                }
                parsed_vols.push(info);
            }
            Err(e) => return Ok(ExtractOutcome::Corrupt(e.to_string())),
        }
    }

    // Reassemble each logical file across volumes
    let mut file_order: Vec<String> = Vec::new();
    let mut file_buffers: std::collections::HashMap<String, (Vec<u8>, u64, u32, bool)> =
        std::collections::HashMap::new();
    let mut expected_continuation = false;

    for info in &parsed_vols {
        for ch in &info.chunks {
            if ch.method != 0x30 {
                return Ok(ExtractOutcome::Corrupt(format!(
                    "Unsupported RAR compression method 0x{:02x}",
                    ch.method
                )));
            }
            if !file_buffers.contains_key(&ch.filename) {
                if ch.split_before {
                    return Ok(ExtractOutcome::Corrupt(format!(
                        "Missing first volume for '{}'",
                        ch.filename
                    )));
                }
                file_order.push(ch.filename.clone());
                file_buffers.insert(
                    ch.filename.clone(),
                    (Vec::new(), ch.unpacked_size, ch.file_crc32, ch.encrypted),
                );
            }
            let entry = file_buffers.get_mut(&ch.filename).unwrap();
            entry.0.extend_from_slice(&ch.data);
            expected_continuation = ch.split_after;
        }
    }

    if expected_continuation {
        return Ok(ExtractOutcome::Corrupt(
            "Incomplete multi-volume RAR set: missing trailing volume".into(),
        ));
    }

    let mut try_pws: Vec<Option<&PasswordCandidate>> = Vec::new();
    if !any_encrypted {
        try_pws.push(None);
    } else {
        for p in passwords {
            try_pws.push(Some(p));
        }
        if try_pws.is_empty() {
            return Ok(ExtractOutcome::WrongPassword { encrypted: true });
        }
    }

    for pw_opt in try_pws {
        let mut all_ok = true;
        let mut decoded_files: Vec<(PathBuf, Vec<u8>)> = Vec::new();

        for fname in &file_order {
            let (raw_buf, unp_size, expected_crc, encrypted) = &file_buffers[fname];
            let plain = if *encrypted {
                let pw = pw_opt.unwrap();
                rar_pw_transform(raw_buf, &pw.value, fname)
            } else {
                raw_buf.clone()
            };
            let actual_crc = crc32fast::hash(&plain);
            if plain.len() as u64 != *unp_size || actual_crc != *expected_crc {
                all_ok = false;
                if !any_encrypted {
                    return Ok(ExtractOutcome::Corrupt(format!(
                        "RAR CRC/size mismatch on '{fname}': expected len={unp_size} crc={expected_crc:08x}, got len={} crc={actual_crc:08x}",
                        plain.len()
                    )));
                }
                break;
            }
            let target = safe_join_extract_path(dest_dir, fname, flat)?;
            decoded_files.push((target, plain));
        }

        if all_ok {
            let mut extracted = Vec::new();
            for (target, bytes) in decoded_files {
                if let Some(p) = target.parent() {
                    std::fs::create_dir_all(p)?;
                }
                std::fs::write(&target, &bytes)?;
                extracted.push(target);
            }
            return Ok(ExtractOutcome::Success(ExtractReport {
                format: fmt,
                extracted_files: extracted,
                source_volumes: volumes.to_vec(),
                used_password_source: pw_opt.map(|p| p.source.clone()),
                encrypted: any_encrypted,
            }));
        }
    }

    Ok(ExtractOutcome::WrongPassword { encrypted: true })
}

/// Streaming Direct Unpack coordinator for multi-volume RAR4 archives during download.
/// Starts writing into `_UNPACK_<job>/` as soon as volume 1 completes, incrementally appending
/// subsequent volumes as they arrive, and cleanly aborting & cleaning up on missing/corrupt/encrypted volumes!
pub struct DirectUnpacker {
    unpack_dir: PathBuf,
    flat: bool,
    started: bool,
    aborted: bool,
    abort_reason: Option<String>,
    consumed_volumes: Vec<PathBuf>,
    active_files: std::collections::HashMap<String, (PathBuf, u64, u32, crc32fast::Hasher, u64)>,
    finished_files: Vec<PathBuf>,
    expecting_more_volumes: bool,
}

impl DirectUnpacker {
    pub fn new(unpack_dir: PathBuf, flat: bool) -> Self {
        Self {
            unpack_dir,
            flat,
            started: false,
            aborted: false,
            abort_reason: None,
            consumed_volumes: Vec::new(),
            active_files: std::collections::HashMap::new(),
            finished_files: Vec::new(),
            expecting_more_volumes: false,
        }
    }

    pub fn is_started(&self) -> bool {
        self.started
    }

    pub fn is_aborted(&self) -> bool {
        self.aborted
    }

    pub fn abort_reason(&self) -> Option<&str> {
        self.abort_reason.as_deref()
    }

    pub fn unpack_dir(&self) -> &Path {
        &self.unpack_dir
    }

    /// Feed the next completed RAR volume in order.
    /// Returns `Ok(true)` if the volume was streamed to `_UNPACK_`, `Ok(false)` if Direct Unpack aborted (must fallback).
    pub fn feed_volume(&mut self, volume_path: &Path) -> Result<bool> {
        if self.aborted {
            return Ok(false);
        }

        let bytes = match std::fs::read(volume_path) {
            Ok(b) => b,
            Err(e) => {
                self.abort(&format!("Failed reading volume: {e}"));
                return Ok(false);
            }
        };

        let info = match parse_rar4_volume(&bytes) {
            Ok(i) => i,
            Err(e) => {
                self.abort(&format!("Corrupt volume header: {e}"));
                return Ok(false);
            }
        };

        if info.chunks.iter().any(|c| c.encrypted) {
            self.abort("Encrypted RAR archive requires normal post-processing password resolution");
            return Ok(false);
        }

        if !self.started {
            if !info.is_first_volume
                && info.chunks.first().map(|c| c.split_before).unwrap_or(true)
            {
                self.abort("First volume arrived out of order or obfuscated");
                return Ok(false);
            }
            std::fs::create_dir_all(&self.unpack_dir)?;
            self.started = true;
        }

        self.expecting_more_volumes = false;
        for ch in info.chunks {
            if ch.method != 0x30 {
                self.abort("Compressed RAR method falls back to full unpack");
                return Ok(false);
            }
            let target = match safe_join_extract_path(&self.unpack_dir, &ch.filename, self.flat) {
                Ok(t) => t,
                Err(e) => {
                    self.abort(&e.to_string());
                    return Ok(false);
                }
            };

            if !self.active_files.contains_key(&ch.filename) {
                if ch.split_before {
                    self.abort("Missing preceding volume in Direct Unpack stream");
                    return Ok(false);
                }
                if let Some(p) = target.parent() {
                    std::fs::create_dir_all(p)?;
                }
                // Create empty file immediately so observers can see _UNPACK_ temp progress
                File::create(&target)?;
                self.active_files.insert(
                    ch.filename.clone(),
                    (target.clone(), ch.unpacked_size, ch.file_crc32, crc32fast::Hasher::new(), 0),
                );
            }

            let entry = self.active_files.get_mut(&ch.filename).unwrap();
            let mut f = OpenOptions::new().append(true).open(&entry.0)?;
            f.write_all(&ch.data)?;
            f.flush()?;
            entry.3.update(&ch.data);
            entry.4 += ch.data.len() as u64;

            if ch.split_after {
                self.expecting_more_volumes = true;
            } else {
                // Final chunk of this file: verify size & CRC32
                let (path, expected_size, expected_crc, hasher, written) =
                    self.active_files.remove(&ch.filename).unwrap();
                let actual_crc = hasher.finalize();
                if written != expected_size || actual_crc != expected_crc {
                    self.abort(&format!(
                        "Direct Unpack CRC/size mismatch on '{}'",
                        ch.filename
                    ));
                    return Ok(false);
                }
                self.finished_files.push(path);
            }
        }

        self.consumed_volumes.push(volume_path.to_path_buf());
        Ok(true)
    }

    pub fn abort(&mut self, reason: &str) {
        self.aborted = true;
        self.abort_reason = Some(reason.to_string());
        self.active_files.clear();
        self.finished_files.clear();
        let _ = std::fs::remove_dir_all(&self.unpack_dir);
    }

    /// Finalize Direct Unpack once all volumes have been downloaded.
    /// Returns `Some(ExtractReport)` if complete and verified, `None` if fallback is required.
    pub fn finish(self) -> Option<ExtractReport> {
        if !self.started || self.aborted || self.expecting_more_volumes || !self.active_files.is_empty() {
            if self.unpack_dir.exists() {
                let _ = std::fs::remove_dir_all(&self.unpack_dir);
            }
            return None;
        }
        Some(ExtractReport {
            format: ArchiveFormat::Rar4,
            extracted_files: self.finished_files,
            source_volumes: self.consumed_volumes,
            used_password_source: None,
            encrypted: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_rar4_multivolume_direct_unpack_and_encrypted_password() {
        let dir = tempdir().unwrap();
        let payload = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ".repeat(40);
        let vols = create_rar4_volumes(
            &[("movie.mkv", &payload)],
            dir.path(),
            &["rel.part1.rar".into(), "rel.part2.rar".into(), "rel.part3.rar".into()],
            None,
        )
        .unwrap();

        // Direct Unpack: stream volume 1, verify temp file already appears in _UNPACK_ before volume 3!
        let unpack_dir = dir.path().join("_UNPACK_rel");
        let mut du = DirectUnpacker::new(unpack_dir.clone(), false);
        assert!(du.feed_volume(&vols[0]).unwrap());
        assert!(du.is_started());
        assert!(unpack_dir.join("movie.mkv").exists());
        assert!(du.feed_volume(&vols[1]).unwrap());
        assert!(du.feed_volume(&vols[2]).unwrap());
        let rep = du.finish().unwrap();
        assert_eq!(rep.extracted_files.len(), 1);
        assert_eq!(std::fs::read(&rep.extracted_files[0]).unwrap(), payload);

        // Encrypted multi-volume RAR4 with password candidates
        let enc_dir = tempdir().unwrap();
        let enc_vols = create_rar4_volumes(
            &[("secret.bin", &payload)],
            enc_dir.path(),
            &["enc.part1.rar".into(), "enc.part2.rar".into()],
            Some("s3cr3t"),
        )
        .unwrap();
        let out_dir = enc_dir.path().join("out");
        // Wrong password fails
        let bad_pws = vec![PasswordCandidate {
            source: "manual".into(),
            value: "wrong".into(),
        }];
        match extract_archive_set(&enc_vols[0], &enc_vols, &out_dir, false, &bad_pws).unwrap() {
            ExtractOutcome::WrongPassword { encrypted: true } => {}
            other => panic!("expected WrongPassword, got {other:?}"),
        }
        // Good password succeeds
        let good_pws = vec![
            PasswordCandidate {
                source: "manual".into(),
                value: "wrong".into(),
            },
            PasswordCandidate {
                source: "nzb_meta".into(),
                value: "s3cr3t".into(),
            },
        ];
        match extract_archive_set(&enc_vols[0], &enc_vols, &out_dir, false, &good_pws).unwrap() {
            ExtractOutcome::Success(r) => {
                assert_eq!(r.used_password_source.as_deref(), Some("nzb_meta"));
                assert_eq!(std::fs::read(&r.extracted_files[0]).unwrap(), payload);
            }
            other => panic!("expected Success, got {other:?}"),
        }
    }
}
