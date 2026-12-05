use crate::error::{NzbError, Result};
pub use crate::rar::{create_rar4_volumes_real, create_rar5_volumes};
use crate::rar::{
    decode_rar_file_payload_ex, decode_rar_file_to_file, decode_rar_file_to_file_with_options,
    parse_any_rar_volume, parse_rar_volume_headers_from_file,
    parse_rar_volume_headers_from_file_cancellable, rar4_derive_aes128_key_iv_ex, rar5_derive_keys,
    rar5_mac_blake2, rar5_mac_crc32, AesCbcStreamDecryptor, Blake2spHasher, Rar5EncryptionInfo,
    Rar5StreamDecoder, RarArchiveDecoderState, RarChunkDiskSlice, RarDecodeFailure,
    RarFileStreamSpec, RarVolumeHeaderInfo,
};
use bzip2::read::BzDecoder;
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

const COPY_CHUNK_BYTES: usize = 1024 * 1024;

#[inline]
fn is_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|c| c.load(Ordering::Relaxed))
}

#[inline]
fn check_cancelled(cancel: Option<&AtomicBool>) -> Result<()> {
    if is_cancelled(cancel) {
        Err(NzbError::Cancelled)
    } else {
        Ok(())
    }
}

struct CancellableReader<'a, R> {
    inner: R,
    cancel: Option<&'a AtomicBool>,
}

impl<'a, R> CancellableReader<'a, R> {
    fn new(inner: R, cancel: Option<&'a AtomicBool>) -> Self {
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

struct CancellableWriter<'a, W> {
    inner: W,
    cancel: Option<&'a AtomicBool>,
}

impl<'a, W> CancellableWriter<'a, W> {
    fn new(inner: W, cancel: Option<&'a AtomicBool>) -> Self {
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
enum CopySideError {
    Cancelled,
    Read { written: u64, err: std::io::Error },
    Write(std::io::Error),
}

fn map_write_io_error(e: std::io::Error) -> NzbError {
    // Check ENOSPC (28 on Linux/macOS) or StorageFull
    if e.kind() == std::io::ErrorKind::StorageFull || e.raw_os_error() == Some(28) {
        NzbError::DiskFull(e.to_string())
    } else {
        NzbError::Io(e)
    }
}

fn copy_cancellable_tracked<R: Read + ?Sized, W: Write + ?Sized>(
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
fn copy_cancellable<R: Read + ?Sized, W: Write + ?Sized>(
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
enum ExtractCollisionStyle {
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
fn create_unique_extract_file(desired: &Path) -> std::io::Result<(PathBuf, File)> {
    create_unique_extract_file_with_style(desired, ExtractCollisionStyle::Underscore)
}

/// RAR-specific variant using `{stem}({i}){ext}` on filename collision.
fn create_unique_rar_extract_file(desired: &Path) -> std::io::Result<(PathBuf, File)> {
    create_unique_extract_file_with_style(desired, ExtractCollisionStyle::Parens)
}

fn create_unique_extract_file_with_style(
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
    // RAR recovery volumes (`.rev`) may begin with the RAR5 signature; never treat them as data archives.
    if crate::rar_recovery::is_rar_rev_file(path) {
        return None;
    }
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
    extract_archive_set_with_options(
        first_volume,
        all_dir_files,
        dest_dir,
        ExtractOptions {
            flat,
            keep_broken: false,
        },
        passwords,
        None,
    )
}

/// Extract an archive with cooperative cancellation via `cancel`.
/// Returns `Err(NzbError::Cancelled)` promptly when `cancel` becomes `true`.
pub fn extract_archive_set_cancellable(
    first_volume: &Path,
    all_dir_files: &[PathBuf],
    dest_dir: &Path,
    flat: bool,
    passwords: &[PasswordCandidate],
    cancel: Option<&AtomicBool>,
) -> Result<ExtractOutcome> {
    extract_archive_set_with_options(
        first_volume,
        all_dir_files,
        dest_dir,
        ExtractOptions {
            flat,
            keep_broken: false,
        },
        passwords,
        cancel,
    )
}

/// Extract an archive with full extraction options (`flat`, `keep_broken`) and cooperative
/// cancellation via `cancel`.
pub fn extract_archive_set_with_options(
    first_volume: &Path,
    all_dir_files: &[PathBuf],
    dest_dir: &Path,
    options: ExtractOptions,
    passwords: &[PasswordCandidate],
    cancel: Option<&AtomicBool>,
) -> Result<ExtractOutcome> {
    check_cancelled(cancel)?;
    std::fs::create_dir_all(dest_dir)?;
    let fmt = detect_archive_format(first_volume)
        .ok_or_else(|| NzbError::Archive(format!("Unrecognized archive: {}", first_volume.display())))?;

    match fmt {
        ArchiveFormat::Tar => extract_tar(
            CancellableReader::new(File::open(first_volume)?, cancel),
            first_volume,
            dest_dir,
            options,
            fmt,
            cancel,
        ),
        ArchiveFormat::TarGz => {
            let dec = GzDecoder::new(CancellableReader::new(File::open(first_volume)?, cancel));
            extract_tar(dec, first_volume, dest_dir, options, fmt, cancel)
        }
        ArchiveFormat::TarBz2 => {
            let dec = BzDecoder::new(CancellableReader::new(File::open(first_volume)?, cancel));
            extract_tar(dec, first_volume, dest_dir, options, fmt, cancel)
        }
        ArchiveFormat::Zip => extract_zip(first_volume, dest_dir, options, passwords, cancel),
        ArchiveFormat::SevenZ => extract_7z(first_volume, dest_dir, options, passwords, cancel),
        ArchiveFormat::Rar4 | ArchiveFormat::Rar5 => {
            let volumes = discover_rar_volumes_cancellable(first_volume, all_dir_files, cancel)?;
            extract_rar_volumes(&volumes, dest_dir, options, passwords, fmt, cancel)
        }
    }
}

fn extract_tar<R: Read>(
    reader: R,
    source: &Path,
    dest_dir: &Path,
    options: ExtractOptions,
    fmt: ArchiveFormat,
    cancel: Option<&AtomicBool>,
) -> Result<ExtractOutcome> {
    extract_tar_with_creator(reader, source, dest_dir, options, fmt, cancel, |target| {
        create_unique_extract_file(target)
    })
}

fn extract_tar_with_creator<R, W, F>(
    reader: R,
    source: &Path,
    dest_dir: &Path,
    options: ExtractOptions,
    fmt: ArchiveFormat,
    cancel: Option<&AtomicBool>,
    mut create_writer: F,
) -> Result<ExtractOutcome>
where
    R: Read,
    W: Write,
    F: FnMut(&Path) -> std::io::Result<(PathBuf, W)>,
{
    check_cancelled(cancel)?;
    let mut ar = tar::Archive::new(CancellableReader::new(reader, cancel));
    let mut extracted = Vec::new();
    let mut corrupt_files = Vec::new();
    let mut collision_renames = 0usize;
    let entries = match ar.entries() {
        Ok(e) => e,
        Err(e) => {
            if is_cancelled(cancel) {
                return Err(NzbError::Cancelled);
            }
            return Ok(ExtractOutcome::Corrupt(format!("TAR read error: {e}")));
        }
    };
    let mut copy_buf = vec![0u8; COPY_CHUNK_BYTES];
    for entry_res in entries {
        if is_cancelled(cancel) {
            for p in extracted {
                let _ = std::fs::remove_file(p);
            }
            return Err(NzbError::Cancelled);
        }
        let mut entry = match entry_res {
            Ok(e) => e,
            Err(e) => {
                if is_cancelled(cancel) {
                    for p in extracted {
                        let _ = std::fs::remove_file(p);
                    }
                    return Err(NzbError::Cancelled);
                }
                let reason = format!("TAR entry error: {e}");
                if options.keep_broken && !extracted.is_empty() {
                    return Ok(ExtractOutcome::PartialCorrupt {
                        report: ExtractReport {
                            format: fmt,
                            extracted_files: extracted,
                            corrupt_files,
                            collision_renames,
                            source_volumes: vec![source.to_path_buf()],
                            used_password_source: None,
                            encrypted: false,
                        },
                        reason,
                    });
                }
                for p in extracted {
                    let _ = std::fs::remove_file(p);
                }
                return Ok(ExtractOutcome::Corrupt(reason));
            }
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
        let expected_size = entry.size();
        let desired_target = safe_join_extract_path(dest_dir, &path_str, options.flat)?;
        let (target, mut out) = create_writer(&desired_target).map_err(map_write_io_error)?;
        let was_renamed = target != desired_target;
        match copy_cancellable_tracked(&mut entry, &mut out, &mut copy_buf, cancel) {
            Ok(written) => {
                if let Err(e) = out.flush() {
                    drop(out);
                    let _ = std::fs::remove_file(&target);
                    if is_cancelled(cancel) {
                        for p in extracted {
                            let _ = std::fs::remove_file(p);
                        }
                        return Err(NzbError::Cancelled);
                    }
                    return Err(map_write_io_error(e));
                }
                if written < expected_size {
                    let reason = format!(
                        "Truncated TAR entry '{path_str}': expected {expected_size} bytes, got {written}"
                    );
                    if options.keep_broken {
                        drop(out);
                        if written > 0 {
                            if was_renamed {
                                collision_renames += 1;
                            }
                            corrupt_files.push(target.clone());
                            extracted.push(target);
                        } else {
                            let _ = std::fs::remove_file(&target);
                        }
                        if !extracted.is_empty() {
                            return Ok(ExtractOutcome::PartialCorrupt {
                                report: ExtractReport {
                                    format: fmt,
                                    extracted_files: extracted,
                                    corrupt_files,
                                    collision_renames,
                                    source_volumes: vec![source.to_path_buf()],
                                    used_password_source: None,
                                    encrypted: false,
                                },
                                reason,
                            });
                        }
                        return Ok(ExtractOutcome::Corrupt(reason));
                    }
                    drop(out);
                    let _ = std::fs::remove_file(&target);
                    for p in extracted {
                        let _ = std::fs::remove_file(p);
                    }
                    return Ok(ExtractOutcome::Corrupt(reason));
                }
                if was_renamed {
                    collision_renames += 1;
                }
                extracted.push(target);
            }
            Err(CopySideError::Cancelled) => {
                drop(out);
                let _ = std::fs::remove_file(&target);
                for p in extracted {
                    let _ = std::fs::remove_file(p);
                }
                return Err(NzbError::Cancelled);
            }
            Err(CopySideError::Write(e)) => {
                drop(out);
                let _ = std::fs::remove_file(&target);
                return Err(map_write_io_error(e));
            }
            Err(CopySideError::Read { written, err }) => {
                let reason = format!("TAR extract error: {err}");
                if options.keep_broken {
                    if written > 0 {
                        let _ = out.flush();
                        drop(out);
                        if was_renamed {
                            collision_renames += 1;
                        }
                        corrupt_files.push(target.clone());
                        extracted.push(target);
                    } else {
                        drop(out);
                        let _ = std::fs::remove_file(&target);
                    }
                    if !extracted.is_empty() {
                        return Ok(ExtractOutcome::PartialCorrupt {
                            report: ExtractReport {
                                format: fmt,
                                extracted_files: extracted,
                                corrupt_files,
                                collision_renames,
                                source_volumes: vec![source.to_path_buf()],
                                used_password_source: None,
                                encrypted: false,
                            },
                            reason,
                        });
                    }
                    return Ok(ExtractOutcome::Corrupt(reason));
                }
                drop(out);
                let _ = std::fs::remove_file(&target);
                for p in extracted {
                    let _ = std::fs::remove_file(p);
                }
                return Ok(ExtractOutcome::Corrupt(reason));
            }
        }
    }
    Ok(ExtractOutcome::Success(ExtractReport {
        format: fmt,
        extracted_files: extracted,
        corrupt_files: Vec::new(),
        collision_renames,
        source_volumes: vec![source.to_path_buf()],
        used_password_source: None,
        encrypted: false,
    }))
}

fn extract_zip(
    path: &Path,
    dest_dir: &Path,
    options: ExtractOptions,
    passwords: &[PasswordCandidate],
    cancel: Option<&AtomicBool>,
) -> Result<ExtractOutcome> {
    check_cancelled(cancel)?;
    let f = File::open(path)?;
    let mut archive = match zip::ZipArchive::new(CancellableReader::new(f, cancel)) {
        Ok(a) => a,
        Err(e) => {
            if is_cancelled(cancel) {
                return Err(NzbError::Cancelled);
            }
            return Ok(ExtractOutcome::Corrupt(format!("ZIP open error: {e}")));
        }
    };

    // Detect whether any entry is encrypted
    let mut is_encrypted = false;
    for i in 0..archive.len() {
        check_cancelled(cancel)?;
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

    let mut copy_buf = vec![0u8; COPY_CHUNK_BYTES];
    for pw_opt in try_list {
        check_cancelled(cancel)?;
        let mut extracted = Vec::new();
        let mut corrupt_files = Vec::new();
        let mut collision_renames = 0usize;
        let mut pw_failed = false;
        let mut first_error: Option<String> = None;

        for i in 0..archive.len() {
            if is_cancelled(cancel) {
                for p in extracted {
                    let _ = std::fs::remove_file(p);
                }
                return Err(NzbError::Cancelled);
            }
            let entry_res = match pw_opt {
                Some(pw) => archive.by_index_decrypt(i, pw.value.as_bytes()),
                None => archive.by_index(i),
            };
            let mut entry = match entry_res {
                Ok(e) => e,
                Err(_) if is_cancelled(cancel) => {
                    for p in extracted {
                        let _ = std::fs::remove_file(p);
                    }
                    return Err(NzbError::Cancelled);
                }
                Err(zip::result::ZipError::InvalidPassword) => {
                    pw_failed = true;
                    break;
                }
                Err(e) => {
                    if is_encrypted {
                        pw_failed = true;
                        break;
                    }
                    let reason = format!("ZIP entry error: {e}");
                    if options.keep_broken {
                        first_error.get_or_insert(reason);
                        continue;
                    }
                    for p in extracted {
                        let _ = std::fs::remove_file(p);
                    }
                    return Ok(ExtractOutcome::Corrupt(reason));
                }
            };
            if entry.is_dir() {
                continue;
            }
            let desired_target = safe_join_extract_path(dest_dir, entry.name(), options.flat)?;
            let (target, mut out) =
                create_unique_extract_file(&desired_target).map_err(map_write_io_error)?;
            let was_renamed = target != desired_target;
            match copy_cancellable_tracked(&mut entry, &mut out, &mut copy_buf, cancel) {
                Ok(_) => {
                    if let Err(e) = out.flush() {
                        drop(out);
                        let _ = std::fs::remove_file(&target);
                        if is_cancelled(cancel) {
                            for p in extracted {
                                let _ = std::fs::remove_file(p);
                            }
                            return Err(NzbError::Cancelled);
                        }
                        return Err(map_write_io_error(e));
                    }
                    if was_renamed {
                        collision_renames += 1;
                    }
                    extracted.push(target);
                }
                Err(CopySideError::Cancelled) => {
                    drop(out);
                    let _ = std::fs::remove_file(&target);
                    for p in extracted {
                        let _ = std::fs::remove_file(p);
                    }
                    return Err(NzbError::Cancelled);
                }
                Err(CopySideError::Write(e)) => {
                    drop(out);
                    let _ = std::fs::remove_file(&target);
                    return Err(map_write_io_error(e));
                }
                Err(CopySideError::Read { written, err }) => {
                    if is_encrypted {
                        drop(out);
                        let _ = std::fs::remove_file(&target);
                        pw_failed = true;
                        break;
                    }
                    let reason = format!("ZIP extract IO error: {err}");
                    if options.keep_broken {
                        if written > 0 {
                            let _ = out.flush();
                            drop(out);
                            if was_renamed {
                                collision_renames += 1;
                            }
                            corrupt_files.push(target.clone());
                            extracted.push(target);
                        } else {
                            drop(out);
                            let _ = std::fs::remove_file(&target);
                        }
                        first_error.get_or_insert(reason);
                        continue;
                    }
                    drop(out);
                    let _ = std::fs::remove_file(&target);
                    for p in extracted {
                        let _ = std::fs::remove_file(p);
                    }
                    return Ok(ExtractOutcome::Corrupt(reason));
                }
            }
        }

        if !pw_failed {
            if let Some(reason) = first_error {
                if !extracted.is_empty() {
                    return Ok(ExtractOutcome::PartialCorrupt {
                        report: ExtractReport {
                            format: ArchiveFormat::Zip,
                            extracted_files: extracted,
                            corrupt_files,
                            collision_renames,
                            source_volumes: vec![path.to_path_buf()],
                            used_password_source: pw_opt.map(|p| p.source.clone()),
                            encrypted: is_encrypted,
                        },
                        reason,
                    });
                }
                return Ok(ExtractOutcome::Corrupt(reason));
            }
            return Ok(ExtractOutcome::Success(ExtractReport {
                format: ArchiveFormat::Zip,
                extracted_files: extracted,
                corrupt_files: Vec::new(),
                collision_renames,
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
    options: ExtractOptions,
    passwords: &[PasswordCandidate],
    cancel: Option<&AtomicBool>,
) -> Result<ExtractOutcome> {
    check_cancelled(cancel)?;
    struct SevenZRunFailure {
        msg: String,
        cancelled: bool,
        write_err: Option<std::io::Error>,
        extracted: Vec<PathBuf>,
        completed: HashSet<PathBuf>,
        collision_renames: usize,
    }

    let run_extract = |pw: sevenz_rust::Password,
                       keep_partial_on_err: bool|
     -> std::result::Result<(Vec<PathBuf>, usize), SevenZRunFailure> {
        if is_cancelled(cancel) {
            return Err(SevenZRunFailure {
                msg: "cancelled".to_string(),
                cancelled: true,
                write_err: None,
                extracted: Vec::new(),
                completed: HashSet::new(),
                collision_renames: 0,
            });
        }
        let file = match File::open(path) {
            Ok(f) => f,
            Err(e) => {
                return Err(SevenZRunFailure {
                    msg: e.to_string(),
                    cancelled: false,
                    write_err: None,
                    extracted: Vec::new(),
                    completed: HashSet::new(),
                    collision_renames: 0,
                });
            }
        };
        let mut extracted = Vec::new();
        let mut completed = HashSet::new();
        let mut collision_renames = 0usize;
        let mut write_err: Option<std::io::Error> = None;
        let mut copy_buf = vec![0u8; COPY_CHUNK_BYTES];
        let res = sevenz_rust::decompress_with_extract_fn_and_password(
            BufReader::with_capacity(64 * 1024, CancellableReader::new(file, cancel)),
            dest_dir,
            pw,
            |entry, reader, _| {
                if is_cancelled(cancel) {
                    return Err(std::io::Error::other("cancelled").into());
                }
                if entry.is_directory() {
                    return Ok(true);
                }
                let desired_target = safe_join_extract_path(dest_dir, entry.name(), options.flat)
                    .map_err(|e| sevenz_rust::Error::other(e.to_string()))?;
                let (target, out_file) = match create_unique_extract_file(&desired_target) {
                    Ok(v) => v,
                    Err(e) => {
                        let msg = e.to_string();
                        write_err = Some(e);
                        return Err(sevenz_rust::Error::other(msg));
                    }
                };
                let was_renamed = target != desired_target;
                let mut out = CancellableWriter::new(
                    BufWriter::with_capacity(64 * 1024, out_file),
                    cancel,
                );
                match copy_cancellable_tracked(reader, &mut out, &mut copy_buf, cancel) {
                    Ok(_) => {}
                    Err(CopySideError::Cancelled) => {
                        drop(out);
                        let _ = std::fs::remove_file(&target);
                        return Err(std::io::Error::other("cancelled").into());
                    }
                    Err(CopySideError::Write(e)) => {
                        drop(out);
                        let _ = std::fs::remove_file(&target);
                        let msg = e.to_string();
                        write_err = Some(e);
                        return Err(sevenz_rust::Error::other(msg));
                    }
                    Err(CopySideError::Read { written, err }) => {
                        if !is_cancelled(cancel) && keep_partial_on_err && written > 0 {
                            let _ = out.flush();
                            drop(out);
                            if was_renamed {
                                collision_renames += 1;
                            }
                            extracted.push(target);
                        } else {
                            drop(out);
                            let _ = std::fs::remove_file(&target);
                        }
                        return Err(err.into());
                    }
                }
                if let Err(e) = out.flush() {
                    drop(out);
                    let _ = std::fs::remove_file(&target);
                    if !is_cancelled(cancel) {
                        let msg = e.to_string();
                        write_err = Some(e);
                        return Err(sevenz_rust::Error::other(msg));
                    }
                    return Err(e.into());
                }
                if was_renamed {
                    collision_renames += 1;
                }
                completed.insert(target.clone());
                extracted.push(target);
                Ok(true)
            },
        );
        match res {
            Ok(()) => Ok((extracted, collision_renames)),
            Err(e) => Err(SevenZRunFailure {
                msg: e.to_string(),
                cancelled: is_cancelled(cancel),
                write_err,
                extracted,
                completed,
                collision_renames,
            }),
        }
    };

    // 1. Try without password first
    let (first_err, first_partial, first_completed, first_renames) =
        match run_extract(sevenz_rust::Password::empty(), options.keep_broken) {
            Ok((extracted, collision_renames)) => {
                return Ok(ExtractOutcome::Success(ExtractReport {
                    format: ArchiveFormat::SevenZ,
                    extracted_files: extracted,
                    corrupt_files: Vec::new(),
                    collision_renames,
                    source_volumes: vec![path.to_path_buf()],
                    used_password_source: None,
                    encrypted: false,
                }));
            }
            Err(fail) => {
                if fail.cancelled || is_cancelled(cancel) {
                    for p in fail.extracted {
                        let _ = std::fs::remove_file(p);
                    }
                    return Err(NzbError::Cancelled);
                }
                if let Some(we) = fail.write_err {
                    return Err(map_write_io_error(we));
                }
                (
                    fail.msg,
                    fail.extracted,
                    fail.completed,
                    fail.collision_renames,
                )
            }
        };

    let lower_err = first_err.to_ascii_lowercase();
    let looks_encrypted = lower_err.contains("password")
        || lower_err.contains("encrypt")
        || lower_err.contains("aes")
        || lower_err.contains("decrypt")
        || lower_err.contains("maybe");

    if !looks_encrypted && options.keep_broken {
        let mut kept: Vec<PathBuf> = Vec::new();
        for p in &first_partial {
            if let Ok(m) = std::fs::metadata(p) {
                if m.is_file() && m.len() > 0 {
                    kept.push(p.clone());
                } else if m.len() == 0 {
                    let _ = std::fs::remove_file(p);
                }
            }
        }
        kept.sort();
        if !kept.is_empty() {
            let corrupt_files: Vec<PathBuf> = kept
                .iter()
                .filter(|p| !first_completed.contains(*p))
                .cloned()
                .collect();
            return Ok(ExtractOutcome::PartialCorrupt {
                report: ExtractReport {
                    format: ArchiveFormat::SevenZ,
                    extracted_files: kept,
                    corrupt_files,
                    collision_renames: first_renames,
                    source_volumes: vec![path.to_path_buf()],
                    used_password_source: None,
                    encrypted: false,
                },
                reason: format!("7z error: {first_err}"),
            });
        }
    }

    for p in first_partial {
        let _ = std::fs::remove_file(p);
    }

    // 2. Try candidate passwords via AES256SHA256 decryption
    for cand in passwords {
        check_cancelled(cancel)?;
        match run_extract(sevenz_rust::Password::from(cand.value.as_str()), false) {
            Ok((extracted, collision_renames)) => {
                return Ok(ExtractOutcome::Success(ExtractReport {
                    format: ArchiveFormat::SevenZ,
                    extracted_files: extracted,
                    corrupt_files: Vec::new(),
                    collision_renames,
                    source_volumes: vec![path.to_path_buf()],
                    used_password_source: Some(cand.source.clone()),
                    encrypted: true,
                }));
            }
            Err(fail) => {
                for p in fail.extracted {
                    let _ = std::fs::remove_file(p);
                }
                if fail.cancelled || is_cancelled(cancel) {
                    return Err(NzbError::Cancelled);
                }
                if let Some(we) = fail.write_err {
                    return Err(map_write_io_error(we));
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
    discover_rar_volumes_cancellable(first_volume, all_files, None)
}

fn discover_rar_volumes_cancellable(
    first_volume: &Path,
    all_files: &[PathBuf],
    cancel: Option<&AtomicBool>,
) -> Result<Vec<PathBuf>> {
    check_cancelled(cancel)?;
    let mut candidates: Vec<(usize, String, PathBuf)> = Vec::new();
    let first_name = first_volume
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    let stem_prefix = extract_rar_set_prefix(&first_name);

    for p in all_files {
        check_cancelled(cancel)?;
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
            let r1 = parse_rar_volume_headers_from_file_cancellable(first_volume, None, cancel);
            if matches!(r1, Err(NzbError::Cancelled)) {
                return Err(NzbError::Cancelled);
            }
            let r2 = parse_rar_volume_headers_from_file_cancellable(p, None, cancel);
            if matches!(r2, Err(NzbError::Cancelled)) {
                return Err(NzbError::Cancelled);
            }
            if let (Ok(i1), Ok(i2)) = (r1, r2) {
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
    if crate::rar_recovery::is_rar_rev_file(path) {
        return false;
    }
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
    if let Ok(info) = parse_rar_volume_headers_from_file(path, None) {
        return info.is_first_volume
            || (!info.is_multivolume && !info.chunks.is_empty())
            || info.chunks.first().map(|c| !c.split_before).unwrap_or(false);
    }
    false
}

struct StreamableRarFile {
    is_rar5: bool,
    slices: Vec<RarChunkDiskSlice>,
    unpacked_size: u64,
    unp_unknown: bool,
    file_crc32: u32,
    has_crc32: bool,
    blake2sp: Option<[u8; 32]>,
    method: u8,
    unp_ver: u8,
    is_solid: bool,
    use_large_dc: bool,
    dict_size: u64,
    encrypted: bool,
    rar4_salt: Option<[u8; 8]>,
    rar5_crypt: Option<Rar5EncryptionInfo>,
    trailing_incomplete: bool,
}

fn extract_rar_volumes(
    volumes: &[PathBuf],
    dest_dir: &Path,
    options: ExtractOptions,
    passwords: &[PasswordCandidate],
    fmt: ArchiveFormat,
    cancel: Option<&AtomicBool>,
) -> Result<ExtractOutcome> {
    check_cancelled(cancel)?;
    if volumes.is_empty() {
        return Ok(ExtractOutcome::Corrupt("No RAR volumes provided".into()));
    }

    // Probe volume 0 headers only from disk (never loads payloads into RAM)
    let probe = match parse_rar_volume_headers_from_file_cancellable(&volumes[0], None, cancel) {
        Ok(i) => i,
        Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
        Err(e) => return Ok(ExtractOutcome::Corrupt(e.to_string())),
    };

    let mut parsed_vols: Vec<RarVolumeHeaderInfo> = Vec::with_capacity(volumes.len());
    let mut any_encrypted = probe.header_encrypted;
    let mut header_pw_used: Option<PasswordCandidate> = None;
    let mut confirmed_rar350_mode: Option<bool> = None;
    let mut initial_error: Option<String> = None;

    if probe.header_encrypted {
        if passwords.is_empty() {
            return Ok(ExtractOutcome::WrongPassword { encrypted: true });
        }
        struct RarHeaderFallback {
            vols: Vec<RarVolumeHeaderInfo>,
            pw: PasswordCandidate,
            mode_hint: Option<bool>,
            err: Option<String>,
        }
        let mut unlocked = false;
        let mut partial_fallback: Option<RarHeaderFallback> = None;
        let mut corrupt_after_hp_unlock: Option<String> = None;
        for cand in passwords {
            check_cancelled(cancel)?;
            let first_info = match parse_rar_volume_headers_from_file_cancellable(
                &volumes[0],
                Some(&cand.value),
                cancel,
            ) {
                Ok(info)
                    if info.header_decrypted_ok
                        || !info.chunks.is_empty()
                        || !info.header_encrypted =>
                {
                    info
                }
                Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
                _ => continue,
            };
            let mode_hint = first_info.confirmed_rar350_mode;
            let mut attempt_vols = Vec::with_capacity(volumes.len());
            attempt_vols.push(first_info);
            let mut ok = true;
            let mut cand_error: Option<String> = None;
            for v in &volumes[1..] {
                check_cancelled(cancel)?;
                match parse_rar_volume_headers_from_file_cancellable(v, Some(&cand.value), cancel) {
                    Ok(info)
                        if info.header_decrypted_ok
                            || !info.chunks.is_empty()
                            || !info.header_encrypted =>
                    {
                        attempt_vols.push(info);
                    }
                    Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
                    Err(e) if options.keep_broken => {
                        cand_error.get_or_insert_with(|| e.to_string());
                        break;
                    }
                    Err(e) => {
                        // Volume 1 already decrypted cleanly with this password, so a subsequent
                        // volume parse error indicates volume corruption, not a wrong password.
                        corrupt_after_hp_unlock.get_or_insert_with(|| e.to_string());
                        ok = false;
                        break;
                    }
                    Ok(_) => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok && attempt_vols.iter().any(|v| !v.chunks.is_empty()) {
                if cand_error.is_none() {
                    parsed_vols = attempt_vols;
                    header_pw_used = Some(cand.clone());
                    confirmed_rar350_mode = mode_hint;
                    initial_error = None;
                    unlocked = true;
                    break;
                }
                if partial_fallback.is_none() {
                    partial_fallback = Some(RarHeaderFallback {
                        vols: attempt_vols,
                        pw: cand.clone(),
                        mode_hint,
                        err: cand_error,
                    });
                }
            }
        }
        if !unlocked {
            if let Some(fb) = partial_fallback {
                parsed_vols = fb.vols;
                header_pw_used = Some(fb.pw);
                confirmed_rar350_mode = fb.mode_hint;
                initial_error = fb.err;
                unlocked = true;
            }
        }
        if !unlocked {
            if let Some(err) = corrupt_after_hp_unlock {
                return Ok(ExtractOutcome::Corrupt(err));
            }
            return Ok(ExtractOutcome::WrongPassword { encrypted: true });
        }
    } else {
        if probe.chunks.iter().any(|c| c.encrypted) {
            any_encrypted = true;
        }
        parsed_vols.push(probe);
        for v in &volumes[1..] {
            check_cancelled(cancel)?;
            match parse_rar_volume_headers_from_file_cancellable(v, None, cancel) {
                Ok(info) => {
                    if info.header_encrypted {
                        return Ok(ExtractOutcome::WrongPassword { encrypted: true });
                    }
                    if info.chunks.iter().any(|c| c.encrypted) {
                        any_encrypted = true;
                    }
                    parsed_vols.push(info);
                }
                Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
                Err(e) if options.keep_broken => {
                    initial_error.get_or_insert_with(|| e.to_string());
                    break;
                }
                Err(e) => return Ok(ExtractOutcome::Corrupt(e.to_string())),
            }
        }
    }

    let mut file_order: Vec<String> = Vec::new();
    let mut file_entries: std::collections::HashMap<String, StreamableRarFile> =
        std::collections::HashMap::new();
    let mut expected_continuation = false;

    for info in &parsed_vols {
        check_cancelled(cancel)?;
        for ch in &info.chunks {
            check_cancelled(cancel)?;
            if !file_entries.contains_key(&ch.filename) {
                if ch.split_before {
                    let msg = format!("Missing first volume for '{}'", ch.filename);
                    if options.keep_broken {
                        initial_error.get_or_insert(msg);
                        continue;
                    }
                    return Ok(ExtractOutcome::Corrupt(msg));
                }
                file_order.push(ch.filename.clone());
                file_entries.insert(
                    ch.filename.clone(),
                    StreamableRarFile {
                        is_rar5: ch.is_rar5,
                        slices: Vec::new(),
                        unpacked_size: ch.unpacked_size,
                        unp_unknown: ch.unp_unknown,
                        file_crc32: ch.file_crc32,
                        has_crc32: ch.has_crc32,
                        blake2sp: ch.blake2sp,
                        method: ch.method,
                        unp_ver: ch.unp_ver,
                        is_solid: ch.is_solid,
                        use_large_dc: ch.use_large_dc,
                        dict_size: ch.dict_size,
                        encrypted: ch.encrypted,
                        rar4_salt: ch.rar4_salt,
                        rar5_crypt: ch.rar5_crypt.clone(),
                        trailing_incomplete: false,
                    },
                );
            }
            let entry = file_entries.get_mut(&ch.filename).unwrap();
            entry.slices.push(RarChunkDiskSlice {
                volume_path: ch.volume_path.clone(),
                data_offset: ch.data_offset,
                pack_size: ch.pack_size,
            });
            // Authoritative whole-file CRC32 / BLAKE2sp (and RAR5 MAC-CRC32 flag
            // `RAR5_FHCRYPT_CHKSUM`) in multi-volume RAR4 & RAR5 lives on the final chunk (`!split_after`).
            if ch.has_crc32 || ch.blake2sp.is_some() || !ch.split_after {
                entry.file_crc32 = ch.file_crc32;
                entry.has_crc32 = ch.has_crc32;
                entry.blake2sp = ch.blake2sp;
                if let (Some(ref mut dst_ci), Some(ref src_ci)) =
                    (&mut entry.rar5_crypt, &ch.rar5_crypt)
                {
                    dst_ci.use_hash_key = src_ci.use_hash_key;
                }
            }
            if !ch.unp_unknown && ch.unpacked_size > entry.unpacked_size {
                entry.unpacked_size = ch.unpacked_size;
                entry.unp_unknown = false;
            }
            entry.trailing_incomplete = ch.split_after;
            expected_continuation = ch.split_after;
        }
    }

    if expected_continuation {
        let msg = "Incomplete multi-volume RAR set: missing trailing volume".to_string();
        if options.keep_broken {
            initial_error.get_or_insert(msg);
        } else {
            return Ok(ExtractOutcome::Corrupt(msg));
        }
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
        check_cancelled(cancel)?;
        let mut all_ok = true;
        let mut extracted: Vec<PathBuf> = Vec::new();
        let mut corrupt_files: Vec<PathBuf> = Vec::new();
        let mut collision_renames = 0usize;
        let mut dec_state = RarArchiveDecoderState::new();
        let mut first_error: Option<String> = initial_error.clone();
        let mut solid_chain_broken = false;

        for fname in &file_order {
            if is_cancelled(cancel) {
                for p in extracted.drain(..) {
                    let _ = std::fs::remove_file(p);
                }
                return Err(NzbError::Cancelled);
            }
            let entry = &file_entries[fname];
            if solid_chain_broken && entry.is_solid {
                continue;
            }
            let desired_target = safe_join_extract_path(dest_dir, fname, options.flat)?;
            // Atomically reserve a unique output path via `create_new(true)` so we never
            // overwrite an existing file from an earlier archive or flat_unpack collision.
            let (target, reserved_handle) =
                create_unique_rar_extract_file(&desired_target).map_err(map_write_io_error)?;
            let was_renamed = target != desired_target;
            drop(reserved_handle);
            let spec = RarFileStreamSpec {
                is_rar5: entry.is_rar5,
                unpacked_size: entry.unpacked_size,
                unp_unknown: entry.unp_unknown,
                expected_crc32: entry.file_crc32,
                has_crc32: entry.has_crc32,
                expected_blake2sp: entry.blake2sp,
                method: entry.method,
                unp_ver: entry.unp_ver,
                is_solid: entry.is_solid,
                use_large_dc: entry.use_large_dc,
                dict_size: entry.dict_size,
                encrypted: entry.encrypted,
                rar4_salt: entry.rar4_salt,
                rar5_crypt: entry.rar5_crypt.as_ref(),
                confirmed_rar350_mode,
            };

            match decode_rar_file_to_file_with_options(
                &entry.slices,
                &spec,
                pw_opt.map(|p| p.value.as_str()),
                &target,
                &mut dec_state,
                cancel,
                options.keep_broken,
            ) {
                Ok(()) => {
                    if was_renamed {
                        collision_renames += 1;
                    }
                    if entry.trailing_incomplete {
                        corrupt_files.push(target.clone());
                        first_error.get_or_insert_with(|| {
                            format!("Incomplete multi-volume RAR file '{fname}': missing trailing volume")
                        });
                    }
                    extracted.push(target);
                    solid_chain_broken = false;
                }
                Err(RarDecodeFailure::Cancelled) => {
                    let _ = std::fs::remove_file(&target);
                    for p in extracted.drain(..) {
                        let _ = std::fs::remove_file(p);
                    }
                    return Err(NzbError::Cancelled);
                }
                Err(RarDecodeFailure::WrongPassword) => {
                    let _ = std::fs::remove_file(&target);
                    for p in extracted.drain(..) {
                        let _ = std::fs::remove_file(p);
                    }
                    all_ok = false;
                    break;
                }
                Err(RarDecodeFailure::PartialCorrupt(msg)) => {
                    if was_renamed {
                        collision_renames += 1;
                    }
                    corrupt_files.push(target.clone());
                    extracted.push(target);
                    first_error.get_or_insert(msg);
                    solid_chain_broken = true;
                }
                Err(RarDecodeFailure::Corrupt(msg)) => {
                    let _ = std::fs::remove_file(&target);
                    if options.keep_broken {
                        first_error.get_or_insert(msg);
                        solid_chain_broken = true;
                        continue;
                    }
                    for p in extracted.drain(..) {
                        let _ = std::fs::remove_file(p);
                    }
                    return Ok(ExtractOutcome::Corrupt(msg));
                }
            }
        }

        if all_ok {
            if let Some(reason) = first_error {
                if !extracted.is_empty() {
                    return Ok(ExtractOutcome::PartialCorrupt {
                        report: ExtractReport {
                            format: fmt,
                            extracted_files: extracted,
                            corrupt_files,
                            collision_renames,
                            source_volumes: volumes.to_vec(),
                            used_password_source: pw_opt.map(|p| p.source.clone()),
                            encrypted: any_encrypted,
                        },
                        reason,
                    });
                }
                return Ok(ExtractOutcome::Corrupt(reason));
            }
            return Ok(ExtractOutcome::Success(ExtractReport {
                format: fmt,
                extracted_files: extracted,
                corrupt_files: Vec::new(),
                collision_renames,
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
    expected_blake2sp: Option<[u8; 32]>,
    method: u8,
    unp_ver: u8,
    is_solid: bool,
    use_large_dc: bool,
    dict_size: u64,
    encrypted: bool,
    rar4_salt: Option<[u8; 8]>,
    rar5_crypt: Option<Rar5EncryptionInfo>,
    rar5_hash_key: Option<[u8; 32]>,
    /// Incremental CRC32 + byte counter for stored AND streaming compressed RAR5 modes
    hasher: crc32fast::Hasher,
    blake2sp_hasher: Option<Blake2spHasher>,
    written: u64,
    /// Stateful streaming AES-CBC decryptor maintained across volume split boundaries
    aes_stream: Option<AesCbcStreamDecryptor>,
    /// Live incremental streaming decoder for compressed RAR5 multi-volume Direct Unpack
    rar5_stream: Option<Rar5StreamDecoder>,
    /// Disk slice locations for compressed RAR4 multi-volume Direct Unpack (zero RAM buffering)
    rar4_disk_chunks: Vec<RarChunkDiskSlice>,
    /// Buffered output writer kept open across chunks and flushed after each volume
    out_file: Option<BufWriter<File>>,
}

/// Streaming Direct Unpack coordinator for multi-volume RAR4 and RAR5 archives during download.
/// Supports stored, compressed, and encrypted (including `-hp` encrypted header) multi-volume archives
/// with O(1) bounded memory, writing decoded plaintext to `_UNPACK_<job>/` as soon as Volume 1 arrives.
pub struct DirectUnpacker {
    unpack_dir: PathBuf,
    flat: bool,
    passwords: Vec<PasswordCandidate>,
    used_password: Option<PasswordCandidate>,
    confirmed_rar350_mode: Option<bool>,
    any_encrypted: bool,
    started: bool,
    aborted: bool,
    format: ArchiveFormat,
    abort_reason: Option<String>,
    consumed_volumes: Vec<PathBuf>,
    active_files: std::collections::HashMap<String, DirectUnpackActiveFile>,
    finished_files: Vec<PathBuf>,
    collision_renames: usize,
    expecting_more_volumes: bool,
    committed: bool,
}

impl DirectUnpacker {
    pub fn new(unpack_dir: PathBuf, flat: bool) -> Self {
        Self::with_passwords(unpack_dir, flat, Vec::new())
    }

    /// Construct a `DirectUnpacker` with ordered password candidates for `-p` and `-hp` RAR archives.
    pub fn with_passwords(
        unpack_dir: PathBuf,
        flat: bool,
        passwords: Vec<PasswordCandidate>,
    ) -> Self {
        Self {
            unpack_dir,
            flat,
            passwords,
            used_password: None,
            confirmed_rar350_mode: None,
            any_encrypted: false,
            started: false,
            aborted: false,
            format: ArchiveFormat::Rar4,
            abort_reason: None,
            consumed_volumes: Vec::new(),
            active_files: std::collections::HashMap::new(),
            finished_files: Vec::new(),
            collision_renames: 0,
            expecting_more_volumes: false,
            committed: false,
        }
    }

    /// Convenience constructor accepting raw password strings.
    pub fn with_password_strings(
        unpack_dir: PathBuf,
        flat: bool,
        passwords: Vec<String>,
    ) -> Self {
        let candidates = passwords
            .into_iter()
            .filter(|s| !s.trim().is_empty())
            .map(|value| PasswordCandidate {
                source: "direct_unpack".to_string(),
                value,
            })
            .collect();
        Self::with_passwords(unpack_dir, flat, candidates)
    }

    /// Replace or attach candidate passwords before feeding volumes.
    pub fn set_passwords(&mut self, passwords: Vec<PasswordCandidate>) {
        self.passwords = passwords;
    }

    /// Convenience setter accepting raw password strings.
    pub fn set_password_strings(&mut self, passwords: Vec<String>) {
        self.passwords = passwords
            .into_iter()
            .filter(|s| !s.trim().is_empty())
            .map(|value| PasswordCandidate {
                source: "direct_unpack".to_string(),
                value,
            })
            .collect();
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

    /// Number of RAR volumes consumed into this Direct Unpack session so far.
    pub fn consumed_volume_count(&self) -> usize {
        self.consumed_volumes.len()
    }

    /// Flush buffered output bytes of all active in-flight files to disk (used when pausing a job
    /// so extracted progress is durable and visible while paused).
    pub fn flush_active_files(&mut self) {
        for active in self.active_files.values_mut() {
            if let Some(ref mut w) = active.out_file {
                let _ = w.flush();
            }
        }
    }

    /// Atomically move `self.unpack_dir` to a unique sibling path before releasing an external
    /// cache lock, so `Drop` can run `remove_dir_all` outside the lock without racing with a
    /// concurrent resume creating a fresh `_UNPACK_<nzo_id>`.
    pub fn detach_unpack_dir(&mut self) {
        if self.committed || !self.started {
            return;
        }
        self.active_files.clear();
        if !self.unpack_dir.exists() {
            return;
        }
        if let Some(parent) = self.unpack_dir.parent() {
            let dead = parent.join(format!("_UNPACK_DEAD_{}", uuid::Uuid::new_v4().simple()));
            if std::fs::rename(&self.unpack_dir, &dead).is_ok() {
                self.unpack_dir = dead;
            }
        }
    }

    fn scan_volume_headers(&mut self, volume_path: &Path) -> Option<RarVolumeHeaderInfo> {
        if let Some(ref cached) = self.used_password {
            match parse_rar_volume_headers_from_file(volume_path, Some(&cached.value)) {
                Ok(info) => {
                    if info.header_encrypted && !info.header_decrypted_ok && info.chunks.is_empty()
                    {
                        self.abort("Encrypted RAR volume header failed with cached password");
                        return None;
                    }
                    if info.header_encrypted {
                        self.any_encrypted = true;
                    }
                    if self.confirmed_rar350_mode.is_none() {
                        self.confirmed_rar350_mode = info.confirmed_rar350_mode;
                    }
                    return Some(info);
                }
                Err(e) => {
                    self.abort(&format!("Corrupt volume header: {e}"));
                    return None;
                }
            }
        }

        let probe = match parse_rar_volume_headers_from_file(volume_path, None) {
            Ok(i) => i,
            Err(e) => {
                self.abort(&format!("Corrupt volume header: {e}"));
                return None;
            }
        };

        if !probe.header_encrypted {
            return Some(probe);
        }

        self.any_encrypted = true;
        if self.passwords.is_empty() {
            self.abort("Encrypted RAR archive requires password resolution");
            return None;
        }

        let cands = self.passwords.clone();
        for cand in cands {
            if let Ok(info) = parse_rar_volume_headers_from_file(volume_path, Some(&cand.value)) {
                if info.header_decrypted_ok || !info.chunks.is_empty() {
                    self.confirmed_rar350_mode = info.confirmed_rar350_mode;
                    self.used_password = Some(cand);
                    return Some(info);
                }
            }
        }

        self.abort("Encrypted RAR header could not be decrypted with candidate passwords");
        None
    }

    /// Feed the next completed RAR4 or RAR5 volume in order (streaming directly from disk).
    pub fn feed_volume(&mut self, volume_path: &Path) -> Result<bool> {
        if self.aborted {
            return Ok(false);
        }

        let Some(info) = self.scan_volume_headers(volume_path) else {
            return Ok(false);
        };

        if !self.started {
            if !info.is_first_volume
                && info.chunks.first().map(|c| c.split_before).unwrap_or(true)
            {
                self.abort("First volume arrived out of order or obfuscated");
                return Ok(false);
            }
            // Remove any stale partial staging directory left behind by a prior crashed run.
            if self.unpack_dir.exists() {
                let _ = std::fs::remove_dir_all(&self.unpack_dir);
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
        let mut read_buf = vec![0u8; 64 * 1024];
        let mut plain_buf = Vec::with_capacity(64 * 1024 + 16);

        for ch in info.chunks {
            let target = match safe_join_extract_path(&self.unpack_dir, &ch.filename, self.flat) {
                Ok(t) => t,
                Err(e) => {
                    self.abort(&e.to_string());
                    return Ok(false);
                }
            };

            let is_stored = (ch.is_rar5 && ch.method == 0) || (!ch.is_rar5 && ch.method == 0x30);
            if ch.encrypted {
                self.any_encrypted = true;
            }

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

                // Initialize streaming cipher if this entry is encrypted
                let mut aes_stream: Option<AesCbcStreamDecryptor> = None;
                let mut rar5_hash_key: Option<[u8; 32]> = None;
                if ch.encrypted {
                    if ch.is_rar5 {
                        let Some(ci) = ch.rar5_crypt.as_ref() else {
                            self.abort("Encrypted RAR5 entry missing crypto extra record");
                            return Ok(false);
                        };
                        let resolved = if let Some(ref cached) = self.used_password {
                            let (ak, hk, chk, csum) =
                                rar5_derive_keys(&cached.value, &ci.salt, ci.lg2_count);
                            let ok = ci
                                .pw_check
                                .map(|(ec, es)| chk == ec && csum == es)
                                .unwrap_or(true);
                            if ok {
                                Some((cached.clone(), ak, hk))
                            } else {
                                None
                            }
                        } else {
                            let mut found = None;
                            for cand in &self.passwords {
                                let (ak, hk, chk, csum) =
                                    rar5_derive_keys(&cand.value, &ci.salt, ci.lg2_count);
                                if let Some((ec, es)) = ci.pw_check {
                                    if chk == ec && csum == es {
                                        found = Some((cand.clone(), ak, hk));
                                        break;
                                    }
                                } else if self.passwords.len() == 1 {
                                    found = Some((cand.clone(), ak, hk));
                                    break;
                                }
                            }
                            found
                        };
                        let Some((pw_cand, aes_key, hash_key)) = resolved else {
                            self.abort(
                                "Encrypted RAR5 entry could not be unlocked with candidate passwords",
                            );
                            return Ok(false);
                        };
                        self.used_password = Some(pw_cand);
                        rar5_hash_key = Some(hash_key);
                        aes_stream = Some(AesCbcStreamDecryptor::new(&aes_key, &ci.iv));
                    } else {
                        let pw_cand = if let Some(ref cached) = self.used_password {
                            cached.clone()
                        } else if let Some(first) = self.passwords.first() {
                            self.used_password = Some(first.clone());
                            first.clone()
                        } else {
                            self.abort("Encrypted RAR4 archive requires password resolution");
                            return Ok(false);
                        };
                        let mode = self.confirmed_rar350_mode.unwrap_or(true);
                        let (aes_key, iv) =
                            rar4_derive_aes128_key_iv_ex(&pw_cand.value, ch.rar4_salt.as_ref(), mode);
                        aes_stream = Some(AesCbcStreamDecryptor::new(&aes_key, &iv));
                    }
                }

                let desired_target = target;
                let (target, reserved_file) = match create_unique_rar_extract_file(&desired_target) {
                    Ok(pair) => pair,
                    Err(e) => {
                        self.abort(&format!(
                            "Direct Unpack failed to create output file: {e}"
                        ));
                        return Err(e.into());
                    }
                };
                if target != desired_target {
                    self.collision_renames += 1;
                }
                let out_file = if is_stored || ch.is_rar5 {
                    Some(BufWriter::with_capacity(64 * 1024, reserved_file))
                } else {
                    drop(reserved_file);
                    None
                };
                let rar5_stream = if ch.is_rar5 && !is_stored {
                    let exp = if ch.unp_unknown {
                        None
                    } else {
                        Some(ch.unpacked_size as usize)
                    };
                    Some(Rar5StreamDecoder::new(exp, ch.use_large_dc, ch.dict_size))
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
                        expected_blake2sp: ch.blake2sp,
                        method: ch.method,
                        unp_ver: ch.unp_ver,
                        is_solid: ch.is_solid,
                        use_large_dc: ch.use_large_dc,
                        dict_size: ch.dict_size,
                        encrypted: ch.encrypted,
                        rar4_salt: ch.rar4_salt,
                        rar5_crypt: ch.rar5_crypt.clone(),
                        rar5_hash_key,
                        hasher: crc32fast::Hasher::new(),
                        blake2sp_hasher: if ch.is_rar5 && (ch.blake2sp.is_some() || !ch.has_crc32) {
                            Some(Blake2spHasher::new())
                        } else {
                            None
                        },
                        written: 0,
                        aes_stream,
                        rar5_stream,
                        rar4_disk_chunks: Vec::new(),
                        out_file,
                    },
                );
            }

            let entry = self.active_files.get_mut(&ch.filename).unwrap();
            // Update authoritative CRC32, BLAKE2sp, MAC flag & size from final/continuation chunk header
            if ch.has_crc32 || ch.blake2sp.is_some() || !ch.split_after {
                entry.expected_crc32 = ch.file_crc32;
                entry.has_crc32 = ch.has_crc32;
                entry.expected_blake2sp = ch.blake2sp;
                if let (Some(ref mut dst_ci), Some(ref src_ci)) =
                    (&mut entry.rar5_crypt, &ch.rar5_crypt)
                {
                    dst_ci.use_hash_key = src_ci.use_hash_key;
                }
            }
            if !ch.unp_unknown && ch.unpacked_size > entry.unpacked_size {
                entry.unpacked_size = ch.unpacked_size;
                entry.unp_unknown = false;
            }

            if is_stored {
                let mut vf = File::open(&ch.volume_path)?;
                vf.seek(SeekFrom::Start(ch.data_offset))?;
                let mut remaining = ch.pack_size;
                let out_w = entry.out_file.as_mut().unwrap();
                while remaining > 0 {
                    let to_read = (read_buf.len() as u64).min(remaining) as usize;
                    let n = vf.read(&mut read_buf[..to_read])?;
                    if n == 0 {
                        self.abort(&format!(
                            "Truncated RAR volume chunk on '{}'",
                            ch.filename
                        ));
                        return Ok(false);
                    }
                    remaining -= n as u64;

                    let slice: &[u8] = if let Some(ref mut aes) = entry.aes_stream {
                        plain_buf.clear();
                        aes.decrypt_into(&read_buf[..n], &mut plain_buf);
                        &plain_buf
                    } else {
                        &read_buf[..n]
                    };

                    if !slice.is_empty() {
                        let write_len = if entry.unp_unknown {
                            slice.len()
                        } else {
                            let rem_unp = entry.unpacked_size.saturating_sub(entry.written);
                            (slice.len() as u64).min(rem_unp) as usize
                        };
                        if write_len > 0 {
                            out_w.write_all(&slice[..write_len])?;
                            entry.hasher.update(&slice[..write_len]);
                            if let Some(ref mut b2) = entry.blake2sp_hasher {
                                b2.update(&slice[..write_len]);
                            }
                            entry.written += write_len as u64;
                        }
                    }
                }
                out_w.flush()?;
            } else if entry.rar5_stream.is_some() {
                let mut vf = File::open(&ch.volume_path)?;
                vf.seek(SeekFrom::Start(ch.data_offset))?;
                let mut remaining = ch.pack_size;
                let mut decode_err: Option<String> = None;
                {
                    let dec = entry.rar5_stream.as_mut().unwrap();
                    let out_w = entry.out_file.as_mut().unwrap();
                    while remaining > 0 {
                        let to_read = (read_buf.len() as u64).min(remaining) as usize;
                        let n = vf.read(&mut read_buf[..to_read])?;
                        if n == 0 {
                            decode_err = Some(format!(
                                "Truncated RAR5 compressed volume chunk on '{}'",
                                ch.filename
                            ));
                            break;
                        }
                        remaining -= n as u64;

                        let chunk_slice: &[u8] = if let Some(ref mut aes) = entry.aes_stream {
                            plain_buf.clear();
                            aes.decrypt_into(&read_buf[..n], &mut plain_buf);
                            &plain_buf
                        } else {
                            &read_buf[..n]
                        };
                        if chunk_slice.is_empty() {
                            continue;
                        }
                        dec.feed(chunk_slice);
                        match dec.decode_available() {
                            Ok(plain_chunk) => {
                                if !plain_chunk.is_empty() {
                                    out_w.write_all(&plain_chunk)?;
                                    entry.hasher.update(&plain_chunk);
                                    if let Some(ref mut b2) = entry.blake2sp_hasher {
                                        b2.update(&plain_chunk);
                                    }
                                    entry.written += plain_chunk.len() as u64;
                                }
                            }
                            Err(e) => {
                                decode_err = Some(format!(
                                    "Direct Unpack RAR5 streaming decode failed on '{}': {e}",
                                    ch.filename
                                ));
                                break;
                            }
                        }
                    }
                    if decode_err.is_none() {
                        out_w.flush()?;
                    }
                }
                if let Some(msg) = decode_err {
                    self.abort(&msg);
                    return Ok(false);
                }
            } else {
                entry.rar4_disk_chunks.push(RarChunkDiskSlice {
                    volume_path: ch.volume_path.clone(),
                    data_offset: ch.data_offset,
                    pack_size: ch.pack_size,
                });
            }

            if ch.split_after {
                self.expecting_more_volumes = true;
            } else {
                let mut fin = self.active_files.remove(&ch.filename).unwrap();
                if is_stored {
                    if let Some(mut w) = fin.out_file.take() {
                        w.flush()?;
                    }
                    let raw_crc = fin.hasher.finalize();
                    let use_mac_crc = fin.rar5_crypt.as_ref().is_some_and(|ci| ci.use_hash_key);
                    let check_crc = match (use_mac_crc, fin.rar5_hash_key) {
                        (true, Some(ref hk)) => rar5_mac_crc32(hk, raw_crc),
                        _ => raw_crc,
                    };
                    let blake2_ok = if let Some(exp_b2) = fin.expected_blake2sp {
                        let computed = fin
                            .blake2sp_hasher
                            .take()
                            .map(|h| h.finalize())
                            .unwrap_or_else(|| Blake2spHasher::new().finalize());
                        let check_b2 = match (use_mac_crc, fin.rar5_hash_key) {
                            (true, Some(ref hk)) => rar5_mac_blake2(hk, &computed),
                            _ => computed,
                        };
                        check_b2 == exp_b2
                    } else {
                        true
                    };
                    if (!fin.unp_unknown && fin.written != fin.unpacked_size)
                        || (fin.has_crc32 && check_crc != fin.expected_crc32)
                        || !blake2_ok
                    {
                        self.abort(&format!(
                            "Direct Unpack CRC/hash/size mismatch on '{}'",
                            ch.filename
                        ));
                        return Ok(false);
                    }
                } else if let Some(ref mut dec) = fin.rar5_stream {
                    match dec.finish() {
                        Ok(tail) => {
                            if let Some(mut w) = fin.out_file.take() {
                                if !tail.is_empty() {
                                    w.write_all(&tail)?;
                                    fin.hasher.update(&tail);
                                    if let Some(ref mut b2) = fin.blake2sp_hasher {
                                        b2.update(&tail);
                                    }
                                    fin.written += tail.len() as u64;
                                }
                                w.flush()?;
                            }
                            let raw_crc = fin.hasher.finalize();
                            let use_mac_crc =
                                fin.rar5_crypt.as_ref().is_some_and(|ci| ci.use_hash_key);
                            let check_crc = match (use_mac_crc, fin.rar5_hash_key) {
                                (true, Some(ref hk)) => rar5_mac_crc32(hk, raw_crc),
                                _ => raw_crc,
                            };
                            let blake2_ok = if let Some(exp_b2) = fin.expected_blake2sp {
                                let computed = fin
                                    .blake2sp_hasher
                                    .take()
                                    .map(|h| h.finalize())
                                    .unwrap_or_else(|| Blake2spHasher::new().finalize());
                                let check_b2 = match (use_mac_crc, fin.rar5_hash_key) {
                                    (true, Some(ref hk)) => rar5_mac_blake2(hk, &computed),
                                    _ => computed,
                                };
                                check_b2 == exp_b2
                            } else {
                                true
                            };
                            if (!fin.unp_unknown && fin.written != fin.unpacked_size)
                                || (fin.has_crc32 && check_crc != fin.expected_crc32)
                                || !blake2_ok
                            {
                                self.abort(&format!(
                                    "Direct Unpack RAR5 final CRC/hash/size mismatch on '{}'",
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
                    drop(fin.out_file.take());
                    let mut dec_state = RarArchiveDecoderState::new();
                    let spec = RarFileStreamSpec {
                        is_rar5: fin.is_rar5,
                        unpacked_size: fin.unpacked_size,
                        unp_unknown: fin.unp_unknown,
                        expected_crc32: fin.expected_crc32,
                        has_crc32: fin.has_crc32,
                        expected_blake2sp: fin.expected_blake2sp,
                        method: fin.method,
                        unp_ver: fin.unp_ver,
                        is_solid: fin.is_solid,
                        use_large_dc: fin.use_large_dc,
                        dict_size: fin.dict_size,
                        encrypted: fin.encrypted,
                        rar4_salt: fin.rar4_salt,
                        rar5_crypt: fin.rar5_crypt.as_ref(),
                        confirmed_rar350_mode: self.confirmed_rar350_mode,
                    };
                    if let Err(e) = decode_rar_file_to_file(
                        &fin.rar4_disk_chunks,
                        &spec,
                        self.used_password.as_ref().map(|p| p.value.as_str()),
                        &fin.target,
                        &mut dec_state,
                    ) {
                        self.abort(&format!(
                            "Direct Unpack compressed decode failed on '{}': {e:?}",
                            ch.filename
                        ));
                        return Ok(false);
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

    pub fn finish(mut self) -> Option<ExtractReport> {
        if !self.started || self.aborted || self.expecting_more_volumes || !self.active_files.is_empty() {
            self.active_files.clear();
            if self.unpack_dir.exists() {
                let _ = std::fs::remove_dir_all(&self.unpack_dir);
            }
            return None;
        }
        self.committed = true;
        Some(ExtractReport {
            format: self.format,
            extracted_files: std::mem::take(&mut self.finished_files),
            corrupt_files: Vec::new(),
            collision_renames: self.collision_renames,
            source_volumes: std::mem::take(&mut self.consumed_volumes),
            used_password_source: self.used_password.take().map(|p| p.source),
            encrypted: self.any_encrypted,
        })
    }
}

impl Drop for DirectUnpacker {
    fn drop(&mut self) {
        if !self.committed && self.started {
            self.active_files.clear();
            let _ = std::fs::remove_dir_all(&self.unpack_dir);
        }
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

    /// Helper to build genuine RAR4 `-hp` (encrypted headers + encrypted file data) multi-volume archives
    /// with arbitrary (including non-16-byte-aligned) split sizes for self-contained unit testing.
    fn create_rar4_hp_test_volumes(
        filename: &str,
        plain: &[u8],
        output_dir: &Path,
        volume_names: &[String],
        password: &str,
    ) -> Vec<PathBuf> {
        use crate::rar::{aes_cbc_encrypt, rar4_derive_aes128_key_iv, RAR4_SIGNATURE};
        std::fs::create_dir_all(output_dir).unwrap();

        let file_crc = crc32fast::hash(plain);
        let file_salt = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let (fkey, fiv) = rar4_derive_aes128_key_iv(password, Some(&file_salt));
        let encrypted_payload = aes_cbc_encrypt(&fkey, &fiv, plain);

        let num_vols = volume_names.len();
        // Deliberately pick a non-16-byte-aligned split boundary when > 1 volume
        let chunk_sz = if num_vols > 1 {
            let base = encrypted_payload.len() / num_vols;
            if base > 32 && base.is_multiple_of(16) {
                base - 5
            } else {
                base.max(1)
            }
        } else {
            encrypted_payload.len()
        };

        let mut out_paths = Vec::new();
        for (vidx, vname) in volume_names.iter().enumerate() {
            let start = (vidx * chunk_sz).min(encrypted_payload.len());
            let end = if vidx + 1 == num_vols {
                encrypted_payload.len()
            } else {
                ((vidx + 1) * chunk_sz).min(encrypted_payload.len())
            };
            let slice = &encrypted_payload[start..end];
            let split_before = vidx > 0;
            let split_after = vidx + 1 < num_vols;

            let mut buf = Vec::new();
            buf.extend_from_slice(RAR4_SIGNATURE);

            // Main header with MHD_VOLUME (0x0001) | MHD_PASSWORD (0x0080) | optional MHD_FIRSTVOLUME (0x0100)
            let mut mflags: u16 = 0x0080;
            if num_vols > 1 {
                mflags |= 0x0001;
                if vidx == 0 {
                    mflags |= 0x0100;
                }
            }
            let mut main_hdr = vec![0u8, 0, 0x73];
            main_hdr.extend_from_slice(&mflags.to_le_bytes());
            main_hdr.extend_from_slice(&13u16.to_le_bytes());
            main_hdr.extend_from_slice(&[0u8; 6]);
            let mcrc = (crc32fast::hash(&main_hdr[2..]) & 0xFFFF) as u16;
            main_hdr[0..2].copy_from_slice(&mcrc.to_le_bytes());
            buf.extend_from_slice(&main_hdr);

            // File header (encrypted with header salt + AES-128-CBC)
            let nb = filename.as_bytes();
            let head_size = (32 + nb.len() + 8) as u16;
            let mut flags: u16 = 0x8000 | 0x0004 | 0x0400; // LONG_BLOCK | PASSWORD | SALT
            if split_before {
                flags |= 0x0001;
            }
            if split_after {
                flags |= 0x0002;
            }
            let chunk_crc = if split_after {
                crc32fast::hash(slice)
            } else {
                file_crc
            };
            let mut fhdr = Vec::with_capacity(head_size as usize);
            fhdr.extend_from_slice(&[0u8, 0]);
            fhdr.push(0x74);
            fhdr.extend_from_slice(&flags.to_le_bytes());
            fhdr.extend_from_slice(&head_size.to_le_bytes());
            fhdr.extend_from_slice(&(slice.len() as u32).to_le_bytes());
            fhdr.extend_from_slice(&(plain.len() as u32).to_le_bytes());
            fhdr.push(3);
            fhdr.extend_from_slice(&chunk_crc.to_le_bytes());
            fhdr.extend_from_slice(&0u32.to_le_bytes());
            fhdr.push(29);
            fhdr.push(0x30); // Stored
            fhdr.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            fhdr.extend_from_slice(&0o100644u32.to_le_bytes());
            fhdr.extend_from_slice(nb);
            fhdr.extend_from_slice(&file_salt);
            let fcrc = (crc32fast::hash(&fhdr[2..]) & 0xFFFF) as u16;
            fhdr[0..2].copy_from_slice(&fcrc.to_le_bytes());

            let hdr_salt = [0xA0u8.wrapping_add(vidx as u8), 0xB1, 0xC2, 0xD3, 0xE4, 0xF5, 0x06, 0x17];
            let (hkey, hiv) = rar4_derive_aes128_key_iv(password, Some(&hdr_salt));
            let enc_fhdr = aes_cbc_encrypt(&hkey, &hiv, &fhdr);
            buf.extend_from_slice(&hdr_salt);
            buf.extend_from_slice(&enc_fhdr);
            buf.extend_from_slice(slice);

            // Encrypted ENDARC header
            let mut ehdr = vec![0u8, 0, 0x7B, 0, 0, 7, 0];
            let ecrc = (crc32fast::hash(&ehdr[2..]) & 0xFFFF) as u16;
            ehdr[0..2].copy_from_slice(&ecrc.to_le_bytes());
            let end_salt = [0x50u8.wrapping_add(vidx as u8), 0x61, 0x72, 0x83, 0x94, 0xA5, 0xB6, 0xC7];
            let (ekey, eiv) = rar4_derive_aes128_key_iv(password, Some(&end_salt));
            buf.extend_from_slice(&end_salt);
            buf.extend_from_slice(&aes_cbc_encrypt(&ekey, &eiv, &ehdr));

            let p = output_dir.join(vname);
            std::fs::write(&p, &buf).unwrap();
            out_paths.push(p);
        }
        out_paths
    }

    #[test]
    fn test_rar4_hp_multivolume_streaming_direct_unpack_and_extract() {
        let dir = tempdir().unwrap();
        // 150 KiB payload (larger than 64 KiB streaming chunk size, non-16-byte total length)
        let payload: Vec<u8> = (0..153_613usize).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
        let vols = create_rar4_hp_test_volumes(
            "stream_hp.bin",
            &payload,
            dir.path(),
            &[
                "hp_set.part1.rar".into(),
                "hp_set.part2.rar".into(),
                "hp_set.part3.rar".into(),
            ],
            "TopSecretHP#42",
        );

        // 1. DirectUnpacker without password aborts cleanly on `-hp` volume 1
        let no_pw_dir = dir.path().join("_UNPACK_nopw");
        let mut du_nopw = DirectUnpacker::new(no_pw_dir.clone(), false);
        assert!(!du_nopw.feed_volume(&vols[0]).unwrap());
        assert!(du_nopw.is_aborted());
        assert!(du_nopw.finish().is_none());

        // 2. DirectUnpacker with wrong password aborts cleanly
        let bad_dir = dir.path().join("_UNPACK_bad");
        let mut du_bad = DirectUnpacker::with_password_strings(
            bad_dir.clone(),
            false,
            vec!["wrong-pw".into()],
        );
        assert!(!du_bad.feed_volume(&vols[0]).unwrap());
        assert!(du_bad.is_aborted());
        assert!(du_bad.finish().is_none());

        // 3. DirectUnpacker with candidate list [wrong, right] decrypts Vol 1 immediately
        //    and writes real plaintext to disk before Vol 2 and Vol 3 arrive!
        let good_pws = vec![
            PasswordCandidate {
                source: "password_file:1".into(),
                value: "wrong-pw".into(),
            },
            PasswordCandidate {
                source: "manual".into(),
                value: "TopSecretHP#42".into(),
            },
        ];
        let unpack_dir = dir.path().join("_UNPACK_hp");
        let mut du = DirectUnpacker::with_passwords(unpack_dir.clone(), false, good_pws.clone());
        assert!(du.feed_volume(&vols[0]).unwrap());
        assert!(du.is_started());
        let vol1_out = std::fs::read(unpack_dir.join("stream_hp.bin")).unwrap();
        assert!(
            vol1_out.len() > 16_384 && vol1_out.len() < payload.len(),
            "DirectUnpacker must flush decrypted Vol 1 plaintext immediately (got {} of {})",
            vol1_out.len(),
            payload.len()
        );
        assert_eq!(vol1_out, payload[..vol1_out.len()]);

        assert!(du.feed_volume(&vols[1]).unwrap());
        assert!(du.feed_volume(&vols[2]).unwrap());
        let rep = du.finish().unwrap();
        assert!(rep.encrypted);
        assert_eq!(rep.used_password_source.as_deref(), Some("manual"));
        assert_eq!(std::fs::read(&rep.extracted_files[0]).unwrap(), payload);

        // 4. Disk-to-disk streaming extract_archive_set also extracts identically
        let out_dir = dir.path().join("extract_out");
        match extract_archive_set(&vols[0], &vols, &out_dir, false, &good_pws).unwrap() {
            ExtractOutcome::Success(r) => {
                assert!(r.encrypted);
                assert_eq!(r.used_password_source.as_deref(), Some("manual"));
                assert_eq!(std::fs::read(&r.extracted_files[0]).unwrap(), payload);
            }
            other => panic!("expected Success, got {other:?}"),
        }
    }

    #[test]
    fn test_rar5_encrypted_compressed_multivolume_direct_unpack() {
        let dir = tempdir().unwrap();
        let payload: Vec<u8> = (0..1800u32)
            .flat_map(|i| format!("Row {i:04}: Encrypted compressed RAR5 streaming Direct Unpack!\n").into_bytes())
            .collect();
        let vols = create_rar5_volumes(
            &[("enc_comp.txt", &payload)],
            dir.path(),
            &["r5enc.part1.rar".into(), "r5enc.part2.rar".into()],
            true,
            Some("Rar5StreamPass!"),
        )
        .unwrap();

        let unpack_dir = dir.path().join("_UNPACK_r5enc");
        let mut du = DirectUnpacker::with_passwords(
            unpack_dir.clone(),
            false,
            vec![
                PasswordCandidate {
                    source: "wrong".into(),
                    value: "not-it".into(),
                },
                PasswordCandidate {
                    source: "nzb_meta".into(),
                    value: "Rar5StreamPass!".into(),
                },
            ],
        );
        assert!(du.feed_volume(&vols[0]).unwrap());
        let vol1_bytes = std::fs::read(unpack_dir.join("enc_comp.txt")).unwrap();
        assert!(
            !vol1_bytes.is_empty() && vol1_bytes.len() < payload.len(),
            "Encrypted compressed RAR5 Direct Unpack must emit early blocks on Vol 1 (got {} of {})",
            vol1_bytes.len(),
            payload.len()
        );
        assert_eq!(vol1_bytes, payload[..vol1_bytes.len()]);

        assert!(du.feed_volume(&vols[1]).unwrap());
        let rep = du.finish().unwrap();
        assert!(rep.encrypted);
        assert_eq!(rep.used_password_source.as_deref(), Some("nzb_meta"));
        assert_eq!(std::fs::read(&rep.extracted_files[0]).unwrap(), payload);
    }

    #[test]
    fn test_extract_zip_cancellable() {
        let dir = tempdir().unwrap();
        let zip_path = dir.path().join("sample.zip");
        let payload = b"cancellable zip archive payload ".repeat(128);
        {
            let f = File::create(&zip_path).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            zw.start_file("hello.txt", opts).unwrap();
            zw.write_all(&payload).unwrap();
            zw.finish().unwrap();
        }

        // Cancelled flag set -> returns Err(NzbError::Cancelled) immediately
        let cancel_true = AtomicBool::new(true);
        let out_cancelled = dir.path().join("out_cancelled");
        let res = extract_archive_set_cancellable(
            &zip_path,
            std::slice::from_ref(&zip_path),
            &out_cancelled,
            false,
            &[],
            Some(&cancel_true),
        );
        assert!(
            matches!(res, Err(NzbError::Cancelled)),
            "expected Err(NzbError::Cancelled), got {res:?}"
        );

        // Cancelled flag false -> extracts normally
        let cancel_false = AtomicBool::new(false);
        let out_ok = dir.path().join("out_ok");
        match extract_archive_set_cancellable(
            &zip_path,
            std::slice::from_ref(&zip_path),
            &out_ok,
            false,
            &[],
            Some(&cancel_false),
        )
        .unwrap()
        {
            ExtractOutcome::Success(r) => {
                assert_eq!(r.format, ArchiveFormat::Zip);
                assert_eq!(r.extracted_files.len(), 1);
                assert_eq!(std::fs::read(&r.extracted_files[0]).unwrap(), payload);
            }
            other => panic!("expected Success, got {other:?}"),
        }
    }

    #[test]
    fn test_extract_rar_cancellable() {
        let dir = tempdir().unwrap();
        let payload = b"cancellable rar4 and rar5 archive payload data! ".repeat(256);

        // 1. RAR4 encrypted compressed multi-volume
        let r4_vols = create_rar4_volumes_real(
            &[("r4_item.bin", &payload)],
            &dir.path().join("r4"),
            &["set4.part1.rar".into(), "set4.part2.rar".into()],
            true,
            Some("Rar4CancelPass"),
        )
        .unwrap();
        let r4_pws = vec![PasswordCandidate {
            source: "manual".into(),
            value: "Rar4CancelPass".into(),
        }];

        let cancel_true = AtomicBool::new(true);
        let res_r4_cancel = extract_archive_set_cancellable(
            &r4_vols[0],
            &r4_vols,
            &dir.path().join("out_r4_cancel"),
            false,
            &r4_pws,
            Some(&cancel_true),
        );
        assert!(
            matches!(res_r4_cancel, Err(NzbError::Cancelled)),
            "expected RAR4 Err(NzbError::Cancelled), got {res_r4_cancel:?}"
        );

        let cancel_false = AtomicBool::new(false);
        match extract_archive_set_cancellable(
            &r4_vols[0],
            &r4_vols,
            &dir.path().join("out_r4_ok"),
            false,
            &r4_pws,
            Some(&cancel_false),
        )
        .unwrap()
        {
            ExtractOutcome::Success(r) => {
                assert_eq!(r.format, ArchiveFormat::Rar4);
                assert_eq!(std::fs::read(&r.extracted_files[0]).unwrap(), payload);
            }
            other => panic!("expected RAR4 Success, got {other:?}"),
        }

        // 2. RAR5 encrypted compressed multi-volume
        let r5_vols = create_rar5_volumes(
            &[("r5_item.bin", &payload)],
            &dir.path().join("r5"),
            &["set5.part1.rar".into(), "set5.part2.rar".into()],
            true,
            Some("Rar5CancelPass"),
        )
        .unwrap();
        let r5_pws = vec![PasswordCandidate {
            source: "manual".into(),
            value: "Rar5CancelPass".into(),
        }];

        let res_r5_cancel = extract_archive_set_cancellable(
            &r5_vols[0],
            &r5_vols,
            &dir.path().join("out_r5_cancel"),
            false,
            &r5_pws,
            Some(&cancel_true),
        );
        assert!(
            matches!(res_r5_cancel, Err(NzbError::Cancelled)),
            "expected RAR5 Err(NzbError::Cancelled), got {res_r5_cancel:?}"
        );

        match extract_archive_set_cancellable(
            &r5_vols[0],
            &r5_vols,
            &dir.path().join("out_r5_ok"),
            false,
            &r5_pws,
            Some(&cancel_false),
        )
        .unwrap()
        {
            ExtractOutcome::Success(r) => {
                assert_eq!(r.format, ArchiveFormat::Rar5);
                assert_eq!(std::fs::read(&r.extracted_files[0]).unwrap(), payload);
            }
            other => panic!("expected RAR5 Success, got {other:?}"),
        }
    }

    #[test]
    fn test_extract_tar_and_midstream_cancellation() {
        let dir = tempdir().unwrap();
        let tar_path = dir.path().join("sample.tar");
        let payload = b"cancellable tar payload data ".repeat(100);
        {
            let mut builder = tar::Builder::new(File::create(&tar_path).unwrap());
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(payload.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            builder
                .append_data(&mut hdr, "file.txt", &payload[..])
                .unwrap();
            builder.finish().unwrap();
        }

        let cancel_true = AtomicBool::new(true);
        let res = extract_archive_set_cancellable(
            &tar_path,
            std::slice::from_ref(&tar_path),
            &dir.path().join("tar_cancel"),
            false,
            &[],
            Some(&cancel_true),
        );
        assert!(matches!(res, Err(NzbError::Cancelled)));

        let cancel_false = AtomicBool::new(false);
        match extract_archive_set_cancellable(
            &tar_path,
            std::slice::from_ref(&tar_path),
            &dir.path().join("tar_ok"),
            false,
            &[],
            Some(&cancel_false),
        )
        .unwrap()
        {
            ExtractOutcome::Success(r) => {
                assert_eq!(r.format, ArchiveFormat::Tar);
                assert_eq!(std::fs::read(&r.extracted_files[0]).unwrap(), payload);
            }
            other => panic!("expected TAR Success, got {other:?}"),
        }

        // Verify mid-stream abort via copy_cancellable + CancellableWriter
        struct FlipAfterOneRead<'a> {
            cancel: &'a AtomicBool,
            reads: usize,
        }
        impl Read for FlipAfterOneRead<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.reads += 1;
                if self.reads == 1 {
                    buf[..16].fill(0xAB);
                    self.cancel.store(true, Ordering::Relaxed);
                    Ok(16)
                } else {
                    buf[..16].fill(0xCD);
                    Ok(16)
                }
            }
        }

        let mid_cancel = AtomicBool::new(false);
        let mut src = FlipAfterOneRead {
            cancel: &mid_cancel,
            reads: 0,
        };
        let mut sink = CancellableWriter::new(Vec::new(), Some(&mid_cancel));
        let mut buf = [0u8; 32];
        let err = copy_cancellable(&mut src, &mut sink, &mut buf, Some(&mid_cancel)).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::Other);
        assert!(sink.inner.is_empty());
    }

    #[test]
    fn test_extract_7z_cancellable() {
        let dir = tempdir().unwrap();
        let src_dir = dir.path().join("src_7z");
        std::fs::create_dir_all(&src_dir).unwrap();
        let payload = b"cancellable 7z payload content ".repeat(128);
        std::fs::write(src_dir.join("doc.txt"), &payload).unwrap();

        let sz_path = dir.path().join("sample.7z");
        sevenz_rust::compress_to_path(&src_dir, &sz_path).unwrap();

        let cancel_true = AtomicBool::new(true);
        let res = extract_archive_set_cancellable(
            &sz_path,
            std::slice::from_ref(&sz_path),
            &dir.path().join("out_7z_cancel"),
            false,
            &[],
            Some(&cancel_true),
        );
        assert!(
            matches!(res, Err(NzbError::Cancelled)),
            "expected 7z Err(NzbError::Cancelled), got {res:?}"
        );

        let cancel_false = AtomicBool::new(false);
        match extract_archive_set_cancellable(
            &sz_path,
            std::slice::from_ref(&sz_path),
            &dir.path().join("out_7z_ok"),
            false,
            &[],
            Some(&cancel_false),
        )
        .unwrap()
        {
            ExtractOutcome::Success(r) => {
                assert_eq!(r.format, ArchiveFormat::SevenZ);
                assert_eq!(r.extracted_files.len(), 1);
                assert_eq!(std::fs::read(&r.extracted_files[0]).unwrap(), payload);
            }
            other => panic!("expected 7z Success, got {other:?}"),
        }
    }

    #[test]
    fn test_keep_broken_zip_retains_intact_and_partial_files() {
        let dir = tempdir().unwrap();
        let zip_path = dir.path().join("broken_crc.zip");
        let intact_before = b"INTACT_BEFORE_PAYLOAD_0123456789".repeat(64);
        let corrupt_marker = b"CORRUPT_ZIP_ENTRY_UNIQUE_MARKER_";
        let mut corrupt_payload = Vec::new();
        corrupt_payload.extend_from_slice(corrupt_marker);
        corrupt_payload.extend_from_slice(&b"abcdefghijklmnopqrstuvwxyz012345".repeat(64));
        let intact_after = b"INTACT_AFTER_PAYLOAD_9876543210!".repeat(64);

        {
            let f = File::create(&zip_path).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let stored = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            zw.start_file("intact_before.txt", stored).unwrap();
            zw.write_all(&intact_before).unwrap();
            zw.start_file("corrupt_mid.txt", stored).unwrap();
            zw.write_all(&corrupt_payload).unwrap();
            zw.start_file("intact_after.txt", stored).unwrap();
            zw.write_all(&intact_after).unwrap();
            zw.finish().unwrap();
        }

        // Flip a byte inside `corrupt_mid.txt`'s stored payload to trigger a CRC32 mismatch
        let mut raw = std::fs::read(&zip_path).unwrap();
        let pos = raw
            .windows(corrupt_marker.len())
            .position(|w| w == corrupt_marker)
            .expect("marker not found in zip");
        raw[pos + corrupt_marker.len() + 10] ^= 0xFF;
        std::fs::write(&zip_path, &raw).unwrap();

        // keep_broken = false -> Corrupt & output directory cleaned
        let out_false = dir.path().join("out_false");
        match extract_archive_set_with_options(
            &zip_path,
            std::slice::from_ref(&zip_path),
            &out_false,
            ExtractOptions {
                flat: false,
                keep_broken: false,
            },
            &[],
            None,
        )
        .unwrap()
        {
            ExtractOutcome::Corrupt(_) => {}
            other => panic!("expected Corrupt when keep_broken=false, got {other:?}"),
        }
        assert!(!out_false.join("intact_before.txt").exists());
        assert!(!out_false.join("corrupt_mid.txt").exists());
        assert!(!out_false.join("intact_after.txt").exists());

        // keep_broken = true -> PartialCorrupt & intact before/after + corrupt entry preserved
        let out_true = dir.path().join("out_true");
        match extract_archive_set_with_options(
            &zip_path,
            std::slice::from_ref(&zip_path),
            &out_true,
            ExtractOptions {
                flat: false,
                keep_broken: true,
            },
            &[],
            None,
        )
        .unwrap()
        {
            ExtractOutcome::PartialCorrupt { report, reason } => {
                assert_eq!(report.format, ArchiveFormat::Zip);
                assert!(!reason.is_empty());
                assert_eq!(report.extracted_files.len(), 3);
                assert_eq!(report.corrupt_files, vec![out_true.join("corrupt_mid.txt")]);
                assert!(!report.corrupt_files.contains(&out_true.join("intact_before.txt")));
                assert!(!report.corrupt_files.contains(&out_true.join("intact_after.txt")));
                assert_eq!(
                    std::fs::read(out_true.join("intact_before.txt")).unwrap(),
                    intact_before
                );
                let partial = std::fs::read(out_true.join("corrupt_mid.txt")).unwrap();
                assert_eq!(partial.len(), corrupt_payload.len());
                assert_eq!(&partial[..corrupt_marker.len()], corrupt_marker);
                assert_eq!(
                    std::fs::read(out_true.join("intact_after.txt")).unwrap(),
                    intact_after
                );
            }
            other => panic!("expected PartialCorrupt when keep_broken=true, got {other:?}"),
        }
    }

    #[test]
    fn test_keep_broken_tar_truncated_retains_readable_prefix() {
        let dir = tempdir().unwrap();
        let tar_path = dir.path().join("truncated.tar");
        let first_payload = b"FIRST_TAR_ENTRY_INTACT_DATA_1234".repeat(64);
        let second_payload = b"SECOND_TAR_ENTRY_PREFIX_CONTENT!".repeat(128); // 4096 bytes
        let keep_prefix_len = 1500usize;

        {
            let mut builder = tar::Builder::new(File::create(&tar_path).unwrap());
            let mut h1 = tar::Header::new_gnu();
            h1.set_size(first_payload.len() as u64);
            h1.set_mode(0o644);
            h1.set_cksum();
            builder
                .append_data(&mut h1, "first.txt", &first_payload[..])
                .unwrap();

            let mut h2 = tar::Header::new_gnu();
            h2.set_size(second_payload.len() as u64);
            h2.set_mode(0o644);
            h2.set_cksum();
            builder
                .append_data(&mut h2, "second.txt", &second_payload[..])
                .unwrap();
            builder.finish().unwrap();
        }

        // Truncate mid-way through `second.txt` (header1=512, data1=2048, header2=512, prefix=1500)
        let first_padded = first_payload.len().div_ceil(512) * 512;
        let trunc_len = 512 + first_padded + 512 + keep_prefix_len;
        let raw = std::fs::read(&tar_path).unwrap();
        assert!(raw.len() > trunc_len);
        std::fs::write(&tar_path, &raw[..trunc_len]).unwrap();

        // keep_broken = false -> Corrupt & cleaned
        let out_false = dir.path().join("tar_false");
        match extract_archive_set_with_options(
            &tar_path,
            std::slice::from_ref(&tar_path),
            &out_false,
            ExtractOptions {
                flat: false,
                keep_broken: false,
            },
            &[],
            None,
        )
        .unwrap()
        {
            ExtractOutcome::Corrupt(_) => {}
            other => panic!("expected Corrupt on truncated TAR when keep_broken=false, got {other:?}"),
        }
        assert!(!out_false.join("first.txt").exists());
        assert!(!out_false.join("second.txt").exists());

        // keep_broken = true -> PartialCorrupt retaining intact first.txt + readable prefix of second.txt
        let out_true = dir.path().join("tar_true");
        match extract_archive_set_with_options(
            &tar_path,
            std::slice::from_ref(&tar_path),
            &out_true,
            ExtractOptions {
                flat: false,
                keep_broken: true,
            },
            &[],
            None,
        )
        .unwrap()
        {
            ExtractOutcome::PartialCorrupt { report, reason } => {
                assert_eq!(report.format, ArchiveFormat::Tar);
                assert!(!reason.is_empty());
                assert_eq!(report.extracted_files.len(), 2);
                assert_eq!(report.corrupt_files, vec![out_true.join("second.txt")]);
                assert!(!report.corrupt_files.contains(&out_true.join("first.txt")));
                assert_eq!(
                    std::fs::read(out_true.join("first.txt")).unwrap(),
                    first_payload
                );
                assert_eq!(
                    std::fs::read(out_true.join("second.txt")).unwrap(),
                    &second_payload[..keep_prefix_len]
                );
            }
            other => panic!("expected PartialCorrupt on truncated TAR when keep_broken=true, got {other:?}"),
        }
    }

    #[test]
    fn test_keep_broken_rar_corrupt_crc_retains_partial_output_and_still_honors_cancel() {
        let dir = tempdir().unwrap();

        // 1. Single-volume RAR4 with 2 files where the first file has a CRC mismatch
        let marker = b"RAR_BROKEN_FILE_UNIQUE_MARKER___";
        let mut broken_payload = Vec::new();
        broken_payload.extend_from_slice(marker);
        broken_payload.extend_from_slice(&b"0123456789abcdef".repeat(128));
        let intact_payload = b"RAR_SECOND_INTACT_FILE_CONTENT!!".repeat(96);

        let vols = create_rar4_volumes(
            &[("broken.bin", &broken_payload), ("intact.bin", &intact_payload)],
            &dir.path().join("rar_crc"),
            &["crc_test.rar".into()],
            None,
        )
        .unwrap();
        let mut raw = std::fs::read(&vols[0]).unwrap();
        let pos = raw
            .windows(marker.len())
            .position(|w| w == marker)
            .expect("marker not found in RAR volume");
        raw[pos + marker.len() + 16] ^= 0xFF;
        std::fs::write(&vols[0], &raw).unwrap();

        // keep_broken = false -> Corrupt & cleaned
        let out_false = dir.path().join("rar_out_false");
        match extract_archive_set_with_options(
            &vols[0],
            &vols,
            &out_false,
            ExtractOptions {
                flat: false,
                keep_broken: false,
            },
            &[],
            None,
        )
        .unwrap()
        {
            ExtractOutcome::Corrupt(_) => {}
            other => panic!("expected Corrupt when keep_broken=false, got {other:?}"),
        }
        assert!(!out_false.join("broken.bin").exists());
        assert!(!out_false.join("intact.bin").exists());

        // keep_broken = true -> PartialCorrupt retaining broken.bin + intact.bin
        let out_true = dir.path().join("rar_out_true");
        match extract_archive_set_with_options(
            &vols[0],
            &vols,
            &out_true,
            ExtractOptions {
                flat: false,
                keep_broken: true,
            },
            &[],
            None,
        )
        .unwrap()
        {
            ExtractOutcome::PartialCorrupt { report, reason } => {
                assert_eq!(report.format, ArchiveFormat::Rar4);
                assert!(!reason.is_empty());
                assert_eq!(report.extracted_files.len(), 2);
                assert_eq!(report.corrupt_files, vec![out_true.join("broken.bin")]);
                assert!(!report.corrupt_files.contains(&out_true.join("intact.bin")));
                let broken_out = std::fs::read(out_true.join("broken.bin")).unwrap();
                assert_eq!(broken_out.len(), broken_payload.len());
                assert_eq!(&broken_out[..marker.len()], marker);
                assert_eq!(
                    std::fs::read(out_true.join("intact.bin")).unwrap(),
                    intact_payload
                );
            }
            other => panic!("expected PartialCorrupt when keep_broken=true, got {other:?}"),
        }

        // 2. Multi-volume RAR4 missing trailing volume -> keep_broken preserves decoded prefix
        let mv_payload = b"MULTIVOLUME_RAR_PREFIX_PAYLOAD!!".repeat(200);
        let mv_vols = create_rar4_volumes(
            &[("movie.bin", &mv_payload)],
            &dir.path().join("rar_mv"),
            &["mv.part1.rar".into(), "mv.part2.rar".into()],
            None,
        )
        .unwrap();
        let only_first = vec![mv_vols[0].clone()];
        let mv_out_false = dir.path().join("rar_mv_false");
        assert!(matches!(
            extract_archive_set_with_options(
                &only_first[0],
                &only_first,
                &mv_out_false,
                ExtractOptions {
                    flat: false,
                    keep_broken: false,
                },
                &[],
                None,
            )
            .unwrap(),
            ExtractOutcome::Corrupt(_)
        ));
        let mv_out_true = dir.path().join("rar_mv_true");
        match extract_archive_set_with_options(
            &only_first[0],
            &only_first,
            &mv_out_true,
            ExtractOptions {
                flat: false,
                keep_broken: true,
            },
            &[],
            None,
        )
        .unwrap()
        {
            ExtractOutcome::PartialCorrupt { report, reason } => {
                assert_eq!(report.format, ArchiveFormat::Rar4);
                assert!(!reason.is_empty());
                assert_eq!(report.extracted_files.len(), 1);
                assert_eq!(report.corrupt_files, vec![mv_out_true.join("movie.bin")]);
                let prefix = std::fs::read(mv_out_true.join("movie.bin")).unwrap();
                assert!(!prefix.is_empty() && prefix.len() < mv_payload.len());
                assert_eq!(prefix, &mv_payload[..prefix.len()]);
            }
            other => panic!("expected PartialCorrupt for missing trailing RAR volume, got {other:?}"),
        }

        // 3. Cancellation MUST still return Err(NzbError::Cancelled) even with keep_broken=true
        let cancel_true = AtomicBool::new(true);
        let out_cancel = dir.path().join("rar_out_cancel");
        let cancel_res = extract_archive_set_with_options(
            &vols[0],
            &vols,
            &out_cancel,
            ExtractOptions {
                flat: false,
                keep_broken: true,
            },
            &[],
            Some(&cancel_true),
        );
        assert!(
            matches!(cancel_res, Err(NzbError::Cancelled)),
            "expected Err(NzbError::Cancelled) even when keep_broken=true, got {cancel_res:?}"
        );
        assert!(!out_cancel.join("broken.bin").exists());
        assert!(!out_cancel.join("intact.bin").exists());

        // 4. Wrong password MUST still return WrongPassword even with keep_broken=true
        let enc_vols = create_rar4_volumes(
            &[("secret.bin", &intact_payload)],
            &dir.path().join("rar_enc"),
            &["enc.rar".into()],
            Some("correct-pw"),
        )
        .unwrap();
        let bad_pw = vec![PasswordCandidate {
            source: "manual".into(),
            value: "wrong-pw".into(),
        }];
        let out_pw = dir.path().join("rar_out_pw");
        let pw_res = extract_archive_set_with_options(
            &enc_vols[0],
            &enc_vols,
            &out_pw,
            ExtractOptions {
                flat: false,
                keep_broken: true,
            },
            &bad_pw,
            None,
        )
        .unwrap();
        assert!(
            matches!(pw_res, ExtractOutcome::WrongPassword { encrypted: true }),
            "expected WrongPassword even when keep_broken=true, got {pw_res:?}"
        );
        assert!(!out_pw.join("secret.bin").exists());
    }

    #[test]
    fn test_keep_broken_7z_tracks_only_corrupt_files() {
        let dir = tempdir().unwrap();
        let sz_path = dir.path().join("broken_7z.7z");
        let intact_payload = b"SEVENZ_INTACT_ENTRY_DATA_0123456".repeat(64);
        // Use > COPY_CHUNK_BYTES (1 MiB) with an incompressible tail so LZMA2 writes > 1 MiB
        // cleanly on the first read and fails CRC32 cleanly when a tail byte is flipped.
        let mut corrupt_payload = b"SEVENZ_CORRUPT_TAIL_BLOCK_012345".repeat(32 * 1024); // 1 MiB
        let mut state: u32 = 0x1234_5678;
        for _ in 0..(128 * 1024) {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            corrupt_payload.push((state >> 24) as u8);
        }

        let (e1_comp_len, e2_comp_len) = {
            let mut sz = sevenz_rust::SevenZWriter::create(&sz_path).unwrap();
            let mut e1 =
                sevenz_rust::SevenZArchiveEntry::from_path(dir.path(), "intact.txt".to_string());
            e1.is_directory = false;
            e1.has_stream = true;
            e1.size = intact_payload.len() as u64;
            let e1_len = sz
                .push_archive_entry(e1, Some(&intact_payload[..]))
                .unwrap()
                .compressed_size as usize;

            let mut e2 =
                sevenz_rust::SevenZArchiveEntry::from_path(dir.path(), "corrupt.txt".to_string());
            e2.is_directory = false;
            e2.has_stream = true;
            e2.size = corrupt_payload.len() as u64;
            let e2_len = sz
                .push_archive_entry(e2, Some(&corrupt_payload[..]))
                .unwrap()
                .compressed_size as usize;
            sz.finish().unwrap();
            (e1_len, e2_len)
        };

        // Flip a data byte near the end of `corrupt.txt`'s independent packed stream
        // (7z signature header is 32 bytes, followed by stream 0, then stream 1).
        let mut raw = std::fs::read(&sz_path).unwrap();
        let corrupt_off = 32 + e1_comp_len + e2_comp_len - 4;
        raw[corrupt_off] ^= 0xFF;
        std::fs::write(&sz_path, &raw).unwrap();

        let out_true = dir.path().join("sz_keep_broken");
        match extract_archive_set_with_options(
            &sz_path,
            std::slice::from_ref(&sz_path),
            &out_true,
            ExtractOptions {
                flat: false,
                keep_broken: true,
            },
            &[],
            None,
        )
        .unwrap()
        {
            ExtractOutcome::PartialCorrupt { report, reason } => {
                assert_eq!(report.format, ArchiveFormat::SevenZ);
                assert!(!reason.is_empty());
                assert_eq!(report.extracted_files.len(), 2);
                assert!(report.extracted_files.contains(&out_true.join("intact.txt")));
                assert!(!report.corrupt_files.contains(&out_true.join("intact.txt")));
                assert_eq!(report.corrupt_files, vec![out_true.join("corrupt.txt")]);
                assert_eq!(
                    std::fs::read(out_true.join("intact.txt")).unwrap(),
                    intact_payload
                );
            }
            other => panic!("expected PartialCorrupt for 7z keep_broken=true, got {other:?}"),
        }
    }

    #[test]
    fn test_extract_tar_write_side_error_propagates_err_even_with_keep_broken() {
        struct FailAfterBytesWriter {
            inner: File,
            remaining_ok: usize,
            err_kind: std::io::ErrorKind,
            err_msg: &'static str,
        }

        impl Write for FailAfterBytesWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                if self.remaining_ok == 0 {
                    return Err(std::io::Error::new(self.err_kind, self.err_msg));
                }
                let to_write = buf.len().min(self.remaining_ok);
                let n = self.inner.write(&buf[..to_write])?;
                self.remaining_ok -= n;
                Ok(n)
            }

            fn flush(&mut self) -> std::io::Result<()> {
                self.inner.flush()
            }
        }

        let dir = tempdir().unwrap();
        let tar_path = dir.path().join("valid.tar");
        let first_payload = b"TAR_FIRST_VALID_ENTRY_DATA_12345".repeat(32);
        let second_payload = b"TAR_SECOND_ENTRY_FAILS_ON_WRITE!".repeat(64);
        {
            let mut builder = tar::Builder::new(File::create(&tar_path).unwrap());
            let mut h1 = tar::Header::new_gnu();
            h1.set_size(first_payload.len() as u64);
            h1.set_mode(0o644);
            h1.set_cksum();
            builder
                .append_data(&mut h1, "first.txt", &first_payload[..])
                .unwrap();

            let mut h2 = tar::Header::new_gnu();
            h2.set_size(second_payload.len() as u64);
            h2.set_mode(0o644);
            h2.set_cksum();
            builder
                .append_data(&mut h2, "second.txt", &second_payload[..])
                .unwrap();
            builder.finish().unwrap();
        }

        // 1. Simulated destination StorageFull (ENOSPC) mid-write on second.txt with keep_broken=true
        let out_full = dir.path().join("out_full");
        std::fs::create_dir_all(&out_full).unwrap();
        let res_full = extract_tar_with_creator(
            File::open(&tar_path).unwrap(),
            &tar_path,
            &out_full,
            ExtractOptions {
                flat: false,
                keep_broken: true,
            },
            ArchiveFormat::Tar,
            None,
            |target| {
                let (actual, f) = create_unique_extract_file(target)?;
                let limit = if actual.file_name().and_then(|s| s.to_str()) == Some("second.txt") {
                    128
                } else {
                    usize::MAX
                };
                Ok((
                    actual,
                    FailAfterBytesWriter {
                        inner: f,
                        remaining_ok: limit,
                        err_kind: std::io::ErrorKind::StorageFull,
                        err_msg: "simulated no space left on device",
                    },
                ))
            },
        );
        assert!(
            matches!(res_full, Err(NzbError::DiskFull(_))),
            "expected Err(NzbError::DiskFull) on write-side ENOSPC even with keep_broken=true, got {res_full:?}"
        );
        assert!(
            !out_full.join("second.txt").exists(),
            "half-written target must be removed on write-side error"
        );

        // 2. Non-ENOSPC write-side error (PermissionDenied) with keep_broken=true -> Err(NzbError::Io)
        let out_perm = dir.path().join("out_perm");
        std::fs::create_dir_all(&out_perm).unwrap();
        let res_perm = extract_tar_with_creator(
            File::open(&tar_path).unwrap(),
            &tar_path,
            &out_perm,
            ExtractOptions {
                flat: false,
                keep_broken: true,
            },
            ArchiveFormat::Tar,
            None,
            |target| {
                let (actual, f) = create_unique_extract_file(target)?;
                let limit = if actual.file_name().and_then(|s| s.to_str()) == Some("second.txt") {
                    64
                } else {
                    usize::MAX
                };
                Ok((
                    actual,
                    FailAfterBytesWriter {
                        inner: f,
                        remaining_ok: limit,
                        err_kind: std::io::ErrorKind::PermissionDenied,
                        err_msg: "simulated write permission error",
                    },
                ))
            },
        );
        match res_perm {
            Err(NzbError::Io(e)) => assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied),
            other => panic!(
                "expected Err(NzbError::Io(PermissionDenied)) on write-side error, got {other:?}"
            ),
        }
        assert!(!out_perm.join("second.txt").exists());

        // 3. Direct verification of CopySideError read vs write classification
        struct FailReader;
        impl Read for FailReader {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "truncated stream",
                ))
            }
        }
        struct FailWriter;
        impl Write for FailWriter {
            fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::StorageFull,
                    "disk full",
                ))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let mut buf = [0u8; 64];
        let mut sink = Vec::new();
        assert!(matches!(
            copy_cancellable_tracked(&mut FailReader, &mut sink, &mut buf, None),
            Err(CopySideError::Read { written: 0, .. })
        ));
        let mut src = std::io::Cursor::new(b"hello world".as_slice());
        assert!(matches!(
            copy_cancellable_tracked(&mut src, &mut FailWriter, &mut buf, None),
            Err(CopySideError::Write(e)) if e.kind() == std::io::ErrorKind::StorageFull
        ));
    }

    #[test]
    fn test_rar_hp_password_candidates_keep_broken_no_error_pollution() {
        let dir = tempdir().unwrap();
        let payload: Vec<u8> = (0..98_321usize)
            .map(|i| ((i * 29 + 13) & 0xFF) as u8)
            .collect();
        let vols = create_rar4_hp_test_volumes(
            "hp_payload.bin",
            &payload,
            &dir.path().join("hp_intact"),
            &[
                "hp_set.part1.rar".into(),
                "hp_set.part2.rar".into(),
                "hp_set.part3.rar".into(),
            ],
            "RightHeaderPass#99",
        );

        let pws = vec![
            PasswordCandidate {
                source: "password_file:1".into(),
                value: "wrong-candidate-1".into(),
            },
            PasswordCandidate {
                source: "password_file:2".into(),
                value: "wrong-candidate-2".into(),
            },
            PasswordCandidate {
                source: "manual".into(),
                value: "RightHeaderPass#99".into(),
            },
        ];

        // 1. Intact header-encrypted RAR4 multi-volume with [wrong, wrong, right] and keep_broken=true
        //    MUST succeed cleanly (NOT PartialCorrupt) with empty corrupt_files.
        let out_ok = dir.path().join("hp_out_ok");
        match extract_archive_set_with_options(
            &vols[0],
            &vols,
            &out_ok,
            ExtractOptions {
                flat: false,
                keep_broken: true,
            },
            &pws,
            None,
        )
        .unwrap()
        {
            ExtractOutcome::Success(report) => {
                assert_eq!(report.format, ArchiveFormat::Rar4);
                assert!(report.encrypted);
                assert_eq!(report.used_password_source.as_deref(), Some("manual"));
                assert!(report.corrupt_files.is_empty());
                assert_eq!(report.extracted_files, vec![out_ok.join("hp_payload.bin")]);
                assert_eq!(std::fs::read(&report.extracted_files[0]).unwrap(), payload);
            }
            other => panic!(
                "expected ExtractOutcome::Success for intact -hp RAR4 with keep_broken=true, got {other:?}"
            ),
        }

        // 2. Truncated trailing volume on -hp RAR4 with [wrong, right] and keep_broken=true
        //    retains partial prefix and records the truncated file in corrupt_files.
        let trunc_dir = dir.path().join("hp_trunc");
        let trunc_vols = create_rar4_hp_test_volumes(
            "hp_trunc.bin",
            &payload,
            &trunc_dir,
            &["hpt.part1.rar".into(), "hpt.part2.rar".into()],
            "RightHeaderPass#99",
        );
        // Truncate volume 2 inside its main header so header parsing fails on volume 2
        std::fs::write(&trunc_vols[1], b"Rar!\x1a\x07\x00\x01\x02").unwrap();
        let out_trunc = dir.path().join("hp_out_trunc");
        match extract_archive_set_with_options(
            &trunc_vols[0],
            &trunc_vols,
            &out_trunc,
            ExtractOptions {
                flat: false,
                keep_broken: true,
            },
            &pws,
            None,
        )
        .unwrap()
        {
            ExtractOutcome::PartialCorrupt { report, reason } => {
                assert_eq!(report.format, ArchiveFormat::Rar4);
                assert!(!reason.is_empty());
                assert!(report.encrypted);
                assert_eq!(report.extracted_files, vec![out_trunc.join("hp_trunc.bin")]);
                assert_eq!(report.corrupt_files, vec![out_trunc.join("hp_trunc.bin")]);
                let partial = std::fs::read(out_trunc.join("hp_trunc.bin")).unwrap();
                assert!(!partial.is_empty() && partial.len() < payload.len());
                assert_eq!(partial, &payload[..partial.len()]);
            }
            other => panic!(
                "expected PartialCorrupt for truncated trailing -hp RAR4 volume, got {other:?}"
            ),
        }

        // 3. Intact encrypted RAR5 multi-volume with [wrong, right] and keep_broken=true -> Success
        let r5_vols = create_rar5_volumes(
            &[("r5_secret.bin", &payload)],
            &dir.path().join("r5_enc_keep_broken"),
            &["r5kb.part1.rar".into(), "r5kb.part2.rar".into()],
            true,
            Some("RightHeaderPass#99"),
        )
        .unwrap();
        let out_r5 = dir.path().join("r5_out_ok");
        match extract_archive_set_with_options(
            &r5_vols[0],
            &r5_vols,
            &out_r5,
            ExtractOptions {
                flat: false,
                keep_broken: true,
            },
            &pws,
            None,
        )
        .unwrap()
        {
            ExtractOutcome::Success(report) => {
                assert_eq!(report.format, ArchiveFormat::Rar5);
                assert!(report.encrypted);
                assert_eq!(report.used_password_source.as_deref(), Some("manual"));
                assert!(report.corrupt_files.is_empty());
                assert_eq!(std::fs::read(&report.extracted_files[0]).unwrap(), payload);
            }
            other => panic!(
                "expected ExtractOutcome::Success for intact encrypted RAR5 with keep_broken=true, got {other:?}"
            ),
        }
    }
}
