use crate::error::{NzbError, Result};
pub use crate::rar::{create_rar4_volumes_real, create_rar5_volumes};
use crate::rar::{
    decode_rar_file_payload_ex, parse_any_rar_volume, parse_any_rar_volume_with_password,
    Rar5EncryptionInfo, Rar5StreamDecoder, RarArchiveDecoderState, RarDecodeFailure,
};
use bzip2::read::BzDecoder;
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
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
        if n >= 6 && header[..6] == [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C] {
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
        // Clean up any partial files written before a later entry failed password check
        for p in extracted {
            let _ = std::fs::remove_file(p);
        }
    }

    Ok(ExtractOutcome::WrongPassword { encrypted: true })
}

fn extract_7z(
    path: &Path,
    dest_dir: &Path,
    flat: bool,
    passwords: &[PasswordCandidate],
) -> Result<ExtractOutcome> {
    let data = std::fs::read(path)?;

    let run_extract = |pw: sevenz_rust::Password| -> std::result::Result<Vec<PathBuf>, (String, Vec<PathBuf>)> {
        let mut extracted = Vec::new();
        let res = sevenz_rust::decompress_with_extract_fn_and_password(
            Cursor::new(&data),
            dest_dir,
            pw,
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
        match res {
            Ok(()) => Ok(extracted),
            Err(e) => Err((e.to_string(), extracted)),
        }
    };

    // 1. Try without password first
    let first_err = match run_extract(sevenz_rust::Password::empty()) {
        Ok(extracted) => {
            return Ok(ExtractOutcome::Success(ExtractReport {
                format: ArchiveFormat::SevenZ,
                extracted_files: extracted,
                source_volumes: vec![path.to_path_buf()],
                used_password_source: None,
                encrypted: false,
            }));
        }
        Err((msg, partial)) => {
            for p in partial {
                let _ = std::fs::remove_file(p);
            }
            msg
        }
    };

    let lower_err = first_err.to_ascii_lowercase();
    let looks_encrypted = lower_err.contains("password")
        || lower_err.contains("encrypt")
        || lower_err.contains("aes")
        || lower_err.contains("decrypt")
        || lower_err.contains("maybe");

    // 2. Try candidate passwords via AES256SHA256 decryption
    for cand in passwords {
        match run_extract(sevenz_rust::Password::from(cand.value.as_str())) {
            Ok(extracted) => {
                return Ok(ExtractOutcome::Success(ExtractReport {
                    format: ArchiveFormat::SevenZ,
                    extracted_files: extracted,
                    source_volumes: vec![path.to_path_buf()],
                    used_password_source: Some(cand.source.clone()),
                    encrypted: true,
                }));
            }
            Err((_msg, partial)) => {
                for p in partial {
                    let _ = std::fs::remove_file(p);
                }
            }
        }
    }

    if looks_encrypted || !passwords.is_empty() {
        Ok(ExtractOutcome::WrongPassword { encrypted: true })
    } else {
        Ok(ExtractOutcome::Corrupt(format!("7z error: {first_err}")))
    }
}

// ============================================================================
// Unified Pure-Rust RAR4 & RAR5 Multi-Volume Extraction and Direct Unpack
// (Stored + Compressed + Real AES-128/256 CBC Encryption)
// ============================================================================

/// Read entries from a single RAR4 or RAR5 archive in memory (stored or compressed, used by NZB container import).
pub fn read_rar_stored_entries(data: &[u8]) -> Result<Vec<(String, Vec<u8>)>> {
    let info = parse_any_rar_volume(data)?;
    if info.header_encrypted {
        return Err(NzbError::Archive(
            "Encrypted RAR container not supported for NZB auto-import".into(),
        ));
    }
    let mut out = Vec::new();
    let mut dec_state = RarArchiveDecoderState::new();
    for ch in info.chunks {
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
            false,
            ch.rar4_salt,
            ch.rar5_crypt.as_ref(),
            None,
            &mut dec_state,
        )
        .map_err(|e| match e {
            RarDecodeFailure::WrongPassword => NzbError::Archive("Encrypted RAR entry".into()),
            RarDecodeFailure::Corrupt(m) => NzbError::Archive(m),
        })?;
        out.push((ch.filename, plain));
    }
    Ok(out)
}

/// Convenience wrapper for creating RAR4 stored volumes with real RAR4 AES-128-CBC + SHA-1 encryption when password is set.
pub fn create_rar4_volumes(
    files: &[(&str, &[u8])],
    output_dir: &Path,
    volume_names: &[String],
    password: Option<&str>,
) -> Result<Vec<PathBuf>> {
    create_rar4_volumes_real(files, output_dir, volume_names, false, password)
}

/// Discover and order RAR4/RAR5 volumes belonging to the same set, including obfuscated names.
pub fn discover_rar_volumes(first_volume: &Path, all_files: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut candidates: Vec<(usize, String, PathBuf)> = Vec::new();
    let first_name = first_volume
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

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
        if p == first_volume {
            candidates.push((0, fname, p.clone()));
        } else if stem_prefix.is_none() {
            if let (Ok(d1), Ok(d2)) = (std::fs::read(first_volume), std::fs::read(p)) {
                if let (Ok(i1), Ok(i2)) = (parse_any_rar_volume(&d1), parse_any_rar_volume(&d2)) {
                    let n1 = i1.chunks.first().map(|c| c.filename.as_str());
                    let n2 = i2.chunks.first().map(|c| c.filename.as_str());
                    if n1.is_some() && n1 == n2 {
                        let ord = i2
                            .volume_number
                            .map(|v| v as usize)
                            .unwrap_or(if i2.is_first_volume { 0 } else { 1 });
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

/// Returns true if `path` is the first volume of a RAR4 or RAR5 archive set.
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
    if let Ok(data) = std::fs::read(path) {
        if let Ok(info) = parse_any_rar_volume(&data) {
            return info.is_first_volume
                || (!info.is_multivolume && !info.chunks.is_empty())
                || info.chunks.first().map(|c| !c.split_before).unwrap_or(false);
        }
    }
    false
}

struct ReassembledRarFile {
    is_rar5: bool,
    packed: Vec<u8>,
    unpacked_size: u64,
    unp_unknown: bool,
    file_crc32: u32,
    has_crc32: bool,
    method: u8,
    unp_ver: u8,
    is_solid: bool,
    use_large_dc: bool,
    encrypted: bool,
    rar4_salt: Option<[u8; 8]>,
    rar5_crypt: Option<Rar5EncryptionInfo>,
}

fn extract_rar_volumes(
    volumes: &[PathBuf],
    dest_dir: &Path,
    flat: bool,
    passwords: &[PasswordCandidate],
    fmt: ArchiveFormat,
) -> Result<ExtractOutcome> {
    let mut raw_vols = Vec::with_capacity(volumes.len());
    for v in volumes {
        raw_vols.push(std::fs::read(v)?);
    }

    // Probe volume 0 without password first to detect header encryption (`-hp`)
    let probe = match parse_any_rar_volume(&raw_vols[0]) {
        Ok(i) => i,
        Err(e) => return Ok(ExtractOutcome::Corrupt(e.to_string())),
    };

    let mut parsed_vols = Vec::with_capacity(volumes.len());
    let mut any_encrypted = probe.header_encrypted;
    let mut header_pw_used: Option<PasswordCandidate> = None;

    if probe.header_encrypted {
        if passwords.is_empty() {
            return Ok(ExtractOutcome::WrongPassword { encrypted: true });
        }
        let mut unlocked = false;
        for cand in passwords {
            let mut attempt_vols = Vec::with_capacity(raw_vols.len());
            let mut ok = true;
            for raw in &raw_vols {
                match parse_any_rar_volume_with_password(raw, Some(&cand.value)) {
                    Ok(info)
                        if info.header_decrypted_ok
                            || !info.chunks.is_empty()
                            || !info.header_encrypted =>
                    {
                        attempt_vols.push(info);
                    }
                    _ => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok && attempt_vols.iter().any(|v| !v.chunks.is_empty()) {
                parsed_vols = attempt_vols;
                header_pw_used = Some(cand.clone());
                unlocked = true;
                break;
            }
        }
        if !unlocked {
            return Ok(ExtractOutcome::WrongPassword { encrypted: true });
        }
    } else {
        for raw in &raw_vols {
            match parse_any_rar_volume(raw) {
                Ok(info) => {
                    if info.header_encrypted {
                        return Ok(ExtractOutcome::WrongPassword { encrypted: true });
                    }
                    if info.chunks.iter().any(|c| c.encrypted) {
                        any_encrypted = true;
                    }
                    parsed_vols.push(info);
                }
                Err(e) => return Ok(ExtractOutcome::Corrupt(e.to_string())),
            }
        }
    }

    let mut file_order: Vec<String> = Vec::new();
    let mut file_buffers: std::collections::HashMap<String, ReassembledRarFile> =
        std::collections::HashMap::new();
    let mut expected_continuation = false;

    for info in &parsed_vols {
        for ch in &info.chunks {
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
                    ReassembledRarFile {
                        is_rar5: ch.is_rar5,
                        packed: Vec::new(),
                        unpacked_size: ch.unpacked_size,
                        unp_unknown: ch.unp_unknown,
                        file_crc32: ch.file_crc32,
                        has_crc32: ch.has_crc32,
                        method: ch.method,
                        unp_ver: ch.unp_ver,
                        is_solid: ch.is_solid,
                        use_large_dc: ch.use_large_dc,
                        encrypted: ch.encrypted,
                        rar4_salt: ch.rar4_salt,
                        rar5_crypt: ch.rar5_crypt.clone(),
                    },
                );
            }
            let entry = file_buffers.get_mut(&ch.filename).unwrap();
            entry.packed.extend_from_slice(&ch.data);
            // Authoritative whole-file CRC32 in multi-volume RAR4 & RAR5 lives on the FINAL chunk (`!split_after`)!
            if ch.has_crc32 || !ch.split_after {
                entry.file_crc32 = ch.file_crc32;
                entry.has_crc32 = ch.has_crc32;
            }
            if !ch.unp_unknown && ch.unpacked_size > entry.unpacked_size {
                entry.unpacked_size = ch.unpacked_size;
                entry.unp_unknown = false;
            }
            expected_continuation = ch.split_after;
        }
    }

    if expected_continuation {
        return Ok(ExtractOutcome::Corrupt(
            "Incomplete multi-volume RAR set: missing trailing volume".into(),
        ));
    }

    let mut try_pws: Vec<Option<&PasswordCandidate>> = Vec::new();
    if let Some(ref hpw) = header_pw_used {
        try_pws.push(Some(hpw));
    } else if !any_encrypted {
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
        let mut dec_state = RarArchiveDecoderState::new();

        for fname in &file_order {
            let entry = &file_buffers[fname];
            match decode_rar_file_payload_ex(
                entry.is_rar5,
                &entry.packed,
                entry.unpacked_size,
                entry.unp_unknown,
                entry.file_crc32,
                entry.has_crc32,
                entry.method,
                entry.unp_ver,
                entry.is_solid,
                entry.use_large_dc,
                entry.encrypted,
                entry.rar4_salt,
                entry.rar5_crypt.as_ref(),
                pw_opt.map(|p| p.value.as_str()),
                &mut dec_state,
            ) {
                Ok(plain) => {
                    let target = safe_join_extract_path(dest_dir, fname, flat)?;
                    decoded_files.push((target, plain));
                }
                Err(RarDecodeFailure::WrongPassword) => {
                    all_ok = false;
                    break;
                }
                Err(RarDecodeFailure::Corrupt(msg)) => {
                    return Ok(ExtractOutcome::Corrupt(msg));
                }
            }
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

struct DirectUnpackActiveFile {
    is_rar5: bool,
    target: PathBuf,
    unpacked_size: u64,
    unp_unknown: bool,
    expected_crc32: u32,
    has_crc32: bool,
    method: u8,
    unp_ver: u8,
    is_solid: bool,
    /// Incremental CRC32 + byte counter for stored AND streaming compressed RAR5 modes
    hasher: crc32fast::Hasher,
    written: u64,
    /// Live incremental streaming decoder for compressed RAR5 multi-volume Direct Unpack!
    rar5_stream: Option<Rar5StreamDecoder>,
    /// Fallback compressed buffer for RAR4 compressed multi-volume Direct Unpack
    compressed_buf: Vec<u8>,
}

/// Streaming Direct Unpack coordinator for multi-volume RAR4 and RAR5 archives during download.
/// Supports both stored and compressed volumes, creating `_UNPACK_<job>/` output immediately upon volume 1 arrival!
pub struct DirectUnpacker {
    unpack_dir: PathBuf,
    flat: bool,
    started: bool,
    aborted: bool,
    format: ArchiveFormat,
    abort_reason: Option<String>,
    consumed_volumes: Vec<PathBuf>,
    active_files: std::collections::HashMap<String, DirectUnpackActiveFile>,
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
            format: ArchiveFormat::Rar4,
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

    /// Feed the next completed RAR4 or RAR5 volume in order.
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

        let info = match parse_any_rar_volume(&bytes) {
            Ok(i) => i,
            Err(e) => {
                self.abort(&format!("Corrupt volume header: {e}"));
                return Ok(false);
            }
        };

        if info.header_encrypted || info.chunks.iter().any(|c| c.encrypted) {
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
            self.format = if info.is_rar5 {
                ArchiveFormat::Rar5
            } else {
                ArchiveFormat::Rar4
            };
            self.started = true;
        }

        self.expecting_more_volumes = false;
        for ch in info.chunks {
            let target = match safe_join_extract_path(&self.unpack_dir, &ch.filename, self.flat) {
                Ok(t) => t,
                Err(e) => {
                    self.abort(&e.to_string());
                    return Ok(false);
                }
            };

            let is_stored = (ch.is_rar5 && ch.method == 0) || (!ch.is_rar5 && ch.method == 0x30);

            if !self.active_files.contains_key(&ch.filename) {
                if ch.split_before {
                    self.abort("Missing preceding volume in Direct Unpack stream");
                    return Ok(false);
                }
                if ch.is_solid {
                    // Solid archives share dictionary across files; defer to full post-processing
                    self.abort("Solid RAR archive deferred to post-processing unpack");
                    return Ok(false);
                }
                if let Some(p) = target.parent() {
                    std::fs::create_dir_all(p)?;
                }
                File::create(&target)?;
                let rar5_stream = if ch.is_rar5 && !is_stored {
                    let exp = if ch.unp_unknown {
                        None
                    } else {
                        Some(ch.unpacked_size as usize)
                    };
                    Some(Rar5StreamDecoder::new(exp, ch.use_large_dc))
                } else {
                    None
                };
                self.active_files.insert(
                    ch.filename.clone(),
                    DirectUnpackActiveFile {
                        is_rar5: ch.is_rar5,
                        target: target.clone(),
                        unpacked_size: ch.unpacked_size,
                        unp_unknown: ch.unp_unknown,
                        expected_crc32: ch.file_crc32,
                        has_crc32: ch.has_crc32,
                        method: ch.method,
                        unp_ver: ch.unp_ver,
                        is_solid: ch.is_solid,
                        hasher: crc32fast::Hasher::new(),
                        written: 0,
                        rar5_stream,
                        compressed_buf: Vec::new(),
                    },
                );
            }

            let entry = self.active_files.get_mut(&ch.filename).unwrap();
            // Update authoritative CRC32 & size from final/continuation chunk header
            if ch.has_crc32 || !ch.split_after {
                entry.expected_crc32 = ch.file_crc32;
                entry.has_crc32 = ch.has_crc32;
            }
            if !ch.unp_unknown && ch.unpacked_size > entry.unpacked_size {
                entry.unpacked_size = ch.unpacked_size;
                entry.unp_unknown = false;
            }

            if is_stored {
                let mut f = OpenOptions::new().append(true).open(&entry.target)?;
                f.write_all(&ch.data)?;
                f.flush()?;
                entry.hasher.update(&ch.data);
                entry.written += ch.data.len() as u64;
            } else if let Some(ref mut dec) = entry.rar5_stream {
                // True incremental streaming decompression: decode and write plaintext to `_UNPACK_/`
                // immediately as each volume's compressed blocks arrive!
                dec.feed(&ch.data);
                match dec.decode_available() {
                    Ok(plain_chunk) => {
                        if !plain_chunk.is_empty() {
                            let mut f = OpenOptions::new().append(true).open(&entry.target)?;
                            f.write_all(&plain_chunk)?;
                            f.flush()?;
                            entry.hasher.update(&plain_chunk);
                            entry.written += plain_chunk.len() as u64;
                        }
                    }
                    Err(e) => {
                        self.abort(&format!(
                            "Direct Unpack RAR5 streaming decode failed on '{}': {e}",
                            ch.filename
                        ));
                        return Ok(false);
                    }
                }
            } else {
                entry.compressed_buf.extend_from_slice(&ch.data);
            }

            if ch.split_after {
                self.expecting_more_volumes = true;
            } else {
                let mut fin = self.active_files.remove(&ch.filename).unwrap();
                if is_stored {
                    let actual_crc = fin.hasher.finalize();
                    if (!fin.unp_unknown && fin.written != fin.unpacked_size)
                        || (fin.has_crc32 && actual_crc != fin.expected_crc32)
                    {
                        self.abort(&format!(
                            "Direct Unpack CRC/size mismatch on '{}'",
                            ch.filename
                        ));
                        return Ok(false);
                    }
                } else if let Some(ref mut dec) = fin.rar5_stream {
                    match dec.finish() {
                        Ok(tail) => {
                            if !tail.is_empty() {
                                let mut f = OpenOptions::new().append(true).open(&fin.target)?;
                                f.write_all(&tail)?;
                                f.flush()?;
                                fin.hasher.update(&tail);
                                fin.written += tail.len() as u64;
                            }
                            let actual_crc = fin.hasher.finalize();
                            if (!fin.unp_unknown && fin.written != fin.unpacked_size)
                                || (fin.has_crc32 && actual_crc != fin.expected_crc32)
                            {
                                self.abort(&format!(
                                    "Direct Unpack RAR5 final CRC/size mismatch on '{}'",
                                    ch.filename
                                ));
                                return Ok(false);
                            }
                        }
                        Err(e) => {
                            self.abort(&format!(
                                "Direct Unpack RAR5 finish failed on '{}': {e}",
                                ch.filename
                            ));
                            return Ok(false);
                        }
                    }
                } else {
                    let mut dec_state = RarArchiveDecoderState::new();
                    match decode_rar_file_payload_ex(
                        fin.is_rar5,
                        &fin.compressed_buf,
                        fin.unpacked_size,
                        fin.unp_unknown,
                        fin.expected_crc32,
                        fin.has_crc32,
                        fin.method,
                        fin.unp_ver,
                        fin.is_solid,
                        false,
                        false,
                        None,
                        None,
                        None,
                        &mut dec_state,
                    ) {
                        Ok(plain) => {
                            std::fs::write(&fin.target, &plain)?;
                        }
                        Err(e) => {
                            self.abort(&format!(
                                "Direct Unpack compressed decode failed on '{}': {e:?}",
                                ch.filename
                            ));
                            return Ok(false);
                        }
                    }
                }
                self.finished_files.push(fin.target);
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

    pub fn finish(self) -> Option<ExtractReport> {
        if !self.started || self.aborted || self.expecting_more_volumes || !self.active_files.is_empty() {
            if self.unpack_dir.exists() {
                let _ = std::fs::remove_dir_all(&self.unpack_dir);
            }
            return None;
        }
        Some(ExtractReport {
            format: self.format,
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
