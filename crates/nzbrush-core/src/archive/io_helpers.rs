use crate::error::{NzbError, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

pub(super) const COPY_CHUNK_BYTES: usize = 1024 * 1024;

#[inline]
pub(super) fn is_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|c| c.load(Ordering::Relaxed))
}

#[inline]
pub(super) fn check_cancelled(cancel: Option<&AtomicBool>) -> Result<()> {
    if is_cancelled(cancel) {
        Err(NzbError::Cancelled)
    } else {
        Ok(())
    }
}

pub(super) struct CancellableReader<'a, R> {
    inner: R,
    cancel: Option<&'a AtomicBool>,
}

impl<'a, R> CancellableReader<'a, R> {
    pub(super) fn new(inner: R, cancel: Option<&'a AtomicBool>) -> Self {
        Self { inner, cancel }
    }
}

impl<R: Read> Read for CancellableReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if is_cancelled(self.cancel) {
            return Err(std::io::Error::other("cancelled"));
        }
        self.inner.read(buf)
    }
}

impl<R: Seek> Seek for CancellableReader<'_, R> {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        if is_cancelled(self.cancel) {
            return Err(std::io::Error::other("cancelled"));
        }
        self.inner.seek(pos)
    }
}

pub(super) struct CancellableWriter<'a, W> {
    inner: W,
    cancel: Option<&'a AtomicBool>,
}

impl<'a, W> CancellableWriter<'a, W> {
    pub(super) fn new(inner: W, cancel: Option<&'a AtomicBool>) -> Self {
        Self { inner, cancel }
    }
}

impl<W: Write> Write for CancellableWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if is_cancelled(self.cancel) {
            return Err(std::io::Error::other("cancelled"));
        }
        self.inner.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if is_cancelled(self.cancel) {
            return Err(std::io::Error::other("cancelled"));
        }
        self.inner.flush()
    }
}

#[derive(Debug)]
pub(super) enum CopySideError {
    Cancelled,
    Read { written: u64, err: std::io::Error },
    Write(std::io::Error),
}

pub(super) fn map_write_io_error(e: std::io::Error) -> NzbError {
    // Check ENOSPC (28 on Linux/macOS) or StorageFull
    if e.kind() == std::io::ErrorKind::StorageFull || e.raw_os_error() == Some(28) {
        NzbError::DiskFull(e.to_string())
    } else {
        NzbError::Io(e)
    }
}

pub(super) fn copy_cancellable_tracked<R: Read + ?Sized, W: Write + ?Sized>(
    reader: &mut R,
    writer: &mut W,
    buf: &mut [u8],
    cancel: Option<&AtomicBool>,
) -> std::result::Result<u64, CopySideError> {
    let mut total = 0u64;
    loop {
        if is_cancelled(cancel) {
            return Err(CopySideError::Cancelled);
        }
        let n = match reader.read(buf) {
            Ok(n) => n,
            Err(e) => {
                if is_cancelled(cancel) {
                    return Err(CopySideError::Cancelled);
                }
                return Err(CopySideError::Read {
                    written: total,
                    err: e,
                });
            }
        };
        if n == 0 {
            break;
        }
        if is_cancelled(cancel) {
            return Err(CopySideError::Cancelled);
        }
        if let Err(e) = writer.write_all(&buf[..n]) {
            if is_cancelled(cancel) {
                return Err(CopySideError::Cancelled);
            }
            return Err(CopySideError::Write(e));
        }
        total += n as u64;
    }
    Ok(total)
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn copy_cancellable<R: Read + ?Sized, W: Write + ?Sized>(
    reader: &mut R,
    writer: &mut W,
    buf: &mut [u8],
    cancel: Option<&AtomicBool>,
) -> std::io::Result<u64> {
    copy_cancellable_tracked(reader, writer, buf, cancel).map_err(|e| match e {
        CopySideError::Cancelled => std::io::Error::other("cancelled"),
        CopySideError::Read { err, .. } | CopySideError::Write(err) => err,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ExtractCollisionStyle {
    /// `{stem}_{i}{ext}` (ZIP, TAR, 7z).
    Underscore,
    /// `{stem}({i}){ext}` (RAR4, RAR5, DirectUnpacker).
    Parens,
}

/// Atomically create a new extraction output file without overwriting any existing file.
///
/// Opens with `create_new(true)` (`O_CREAT | O_EXCL`). If `desired` already exists (e.g., two
/// archives in the same job contain identical member paths, or `flat_unpack` extracts files with
/// the same filename from different subdirectories), appends `_1`, `_2`, ... before the extension
/// and returns `(actual_path, file)`.
pub(super) fn create_unique_extract_file(desired: &Path) -> std::io::Result<(PathBuf, File)> {
    create_unique_extract_file_with_style(desired, ExtractCollisionStyle::Underscore)
}

/// RAR-specific variant using `{stem}({i}){ext}` on filename collision.
pub(super) fn create_unique_rar_extract_file(desired: &Path) -> std::io::Result<(PathBuf, File)> {
    create_unique_extract_file_with_style(desired, ExtractCollisionStyle::Parens)
}

pub(super) fn create_unique_extract_file_with_style(
    desired: &Path,
    style: ExtractCollisionStyle,
) -> std::io::Result<(PathBuf, File)> {
    if let Some(parent) = desired.parent() {
        std::fs::create_dir_all(parent)?;
    }
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(desired)
    {
        Ok(f) => return Ok((desired.to_path_buf(), f)),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }

    let parent = desired.parent().unwrap_or_else(|| Path::new("."));
    let stem = desired
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let ext = desired
        .extension()
        .map(|s| format!(".{}", s.to_string_lossy()))
        .unwrap_or_default();

    for i in 1..100_000u32 {
        let cand_name = match style {
            ExtractCollisionStyle::Underscore => format!("{stem}_{i}{ext}"),
            ExtractCollisionStyle::Parens => format!("{stem}({i}){ext}"),
        };
        let cand = parent.join(cand_name);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&cand)
        {
            Ok(f) => return Ok((cand, f)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }

    let fallback_name = match style {
        ExtractCollisionStyle::Underscore => {
            format!("{stem}_{}{ext}", uuid::Uuid::new_v4().simple())
        }
        ExtractCollisionStyle::Parens => {
            format!("{stem}({}){ext}", uuid::Uuid::new_v4().simple())
        }
    };
    let fallback = parent.join(fallback_name);
    let f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&fallback)?;
    Ok((fallback, f))
}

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
    let mut push_one = |source: String, value: &str| {
        if !value.is_empty() && seen.insert(value.to_string()) {
            out.push(PasswordCandidate {
                source,
                value: value.to_string(),
            });
        }
    };
    let mut push_exact_and_trimmed = |source: &str, raw: &str, skip_blank: bool| {
        if raw.is_empty() || (skip_blank && raw.trim().is_empty()) {
            return;
        }
        // Preserve leading/trailing spaces verbatim first so space-padded archive passwords
        // work, then queue the trimmed variant as a fallback under a distinct source tag.
        push_one(source.to_string(), raw);
        let trimmed = raw.trim();
        if trimmed != raw && !trimmed.is_empty() {
            push_one(format!("{source}:trimmed"), trimmed);
        }
    };

    if let Some(p) = manual {
        push_exact_and_trimmed("manual", p, false);
    }
    if let Some(p) = name_pw {
        push_exact_and_trimmed("filename", p, false);
    }
    if let Some(p) = nzb_meta_pw {
        push_exact_and_trimmed("nzb_meta", p, false);
    }
    if let Some(p) = indexer_header_pw {
        push_exact_and_trimmed("indexer_header", p, false);
    }
    if let Some(pf) = password_file {
        if let Ok(content) = std::fs::read_to_string(pf) {
            for (idx, line) in content.lines().enumerate() {
                push_exact_and_trimmed(&format!("password_file:{}", idx + 1), line, true);
            }
        }
    }
    out
}

/// Parsed multi-volume 7z filename (`<stem>.7z.<digits>`, 1-based volume numbering).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedSevenZVolume<'a> {
    pub stem: &'a str,
    pub volume_number: u32,
    pub suffix_width: usize,
}

/// Parse a split 7z volume filename such as `movie.7z.001` or `Archive.7Z.041`.
/// Ordinary single-file `.7z` archives return `None`.
pub fn parse_7z_volume_name(filename: &str) -> Option<ParsedSevenZVolume<'_>> {
    let dot_idx = filename.rfind('.')?;
    let digits = &filename[dot_idx + 1..];
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let volume_number = digits.parse::<u32>().ok().filter(|&n| n >= 1)?;
    let before_digits = &filename[..dot_idx];
    let bytes = before_digits.as_bytes();
    if bytes.len() <= 3 {
        return None;
    }
    let ext_start = bytes.len() - 3;
    if !bytes[ext_start..].eq_ignore_ascii_case(b".7z") {
        return None;
    }
    let stem = &before_digits[..ext_start];
    if stem.is_empty() {
        return None;
    }
    Some(ParsedSevenZVolume {
        stem,
        volume_number,
        suffix_width: digits.len(),
    })
}

/// Parse a split 7z volume from a filesystem path's final component.
pub fn parse_7z_volume_path(path: &Path) -> Option<ParsedSevenZVolume<'_>> {
    let fname = path.file_name()?.to_str()?;
    parse_7z_volume_name(fname)
}

/// Returns `true` if `path` is a split 7z continuation volume (`.7z.002` and higher).
pub fn is_7z_continuation_volume(path: &Path) -> bool {
    parse_7z_volume_path(path).is_some_and(|v| v.volume_number >= 2)
}

/// Byte-split ZIP names (.zip.001), not spanned .z01 archives.
pub fn parse_zip_volume_path(path: &Path) -> Option<(&str, u32)> {
    let (base, digits) = path.file_name()?.to_str()?.rsplit_once('.')?;
    let (stem, ext) = base.rsplit_once('.')?;
    if stem.is_empty()
        || !ext.eq_ignore_ascii_case("zip")
        || digits.len() < 3
        || !digits.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let number = digits.parse::<u32>().ok()?;
    (number != 0).then_some((base, number))
}

/// AppleDouble metadata inherits the original extension, including nested archives.
pub(crate) fn is_appledouble(name: &str, header: &[u8]) -> bool {
    name.rsplit(['/', '\\'])
        .next()
        .is_some_and(|leaf| leaf.starts_with("._"))
        && header.starts_with(&[0, 5, 0x16, 7])
}

/// Detect archive format from magic bytes first, falling back to extension.
pub fn detect_archive_format(path: &Path) -> Option<ArchiveFormat> {
    // RAR recovery volumes (`.rev`) may begin with the RAR5 signature; never treat them as data archives.
    if super::rar_recovery::is_rar_rev_file(path) {
        return None;
    }
    // Split 7z continuation volumes (`.7z.002`, `.7z.003`, ...) contain raw payload slices and
    // must never be misclassified as ZIP/RAR/TAR if their leading bytes happen to match another magic.
    if is_7z_continuation_volume(path) {
        return Some(ArchiveFormat::SevenZ);
    }
    let mut header = [0u8; 8];
    if let Ok(mut f) = File::open(path) {
        let n = f.read(&mut header).unwrap_or(0);
        if path
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|name| is_appledouble(name, &header[..n]))
        {
            return None;
        }
        // A continuation can start with arbitrary bytes, including another archive signature.
        if parse_zip_volume_path(path).is_some() {
            return Some(ArchiveFormat::Zip);
        }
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
        if n >= 2
            && header[0] == 0x1F
            && header[1] == 0x8B
            && (lower.ends_with(".tar.gz") || lower.ends_with(".tgz"))
        {
            return Some(ArchiveFormat::TarGz);
        }
        if n >= 3
            && &header[..3] == b"BZh"
            && (lower.ends_with(".tar.bz2") || lower.ends_with(".tbz2"))
        {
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
    } else if lower.ends_with(".7z") || parse_7z_volume_name(&lower).is_some() {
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

#[derive(Debug, Clone, Copy, Default)]
pub struct ExtractOptions {
    pub flat: bool,
    pub keep_broken: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractReport {
    pub format: ArchiveFormat,
    pub extracted_files: Vec<PathBuf>,
    #[serde(default)]
    pub corrupt_files: Vec<PathBuf>,
    #[serde(default)]
    pub collision_renames: usize,
    pub source_volumes: Vec<PathBuf>,
    pub used_password_source: Option<String>,
    pub encrypted: bool,
}

#[derive(Debug, Clone)]
pub enum ExtractOutcome {
    Success(ExtractReport),
    /// Extraction encountered corruption/truncation/missing volumes, but `keep_broken`
    /// preserved one or more readable (intact or partially extracted) output files.
    PartialCorrupt {
        report: ExtractReport,
        reason: String,
    },
    WrongPassword {
        encrypted: bool,
    },
    Corrupt(String),
}
