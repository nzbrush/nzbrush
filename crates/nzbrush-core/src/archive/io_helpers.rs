use super::extract_observer::{
    lookup_unpack_par2_cache, notify_extract_copy_chunk, notify_extract_copy_eof,
    notify_extract_copy_error, notify_extract_copy_start, notify_extract_file_created,
};
use crate::error::{NzbError, Result};
use crate::par2::NestedPar2Cache;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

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
    let obs_active = notify_extract_copy_start();
    let fail_obs = |obs_on: bool| {
        if obs_on {
            notify_extract_copy_error();
        }
    };

    let mut total = 0u64;
    loop {
        if is_cancelled(cancel) {
            fail_obs(obs_active);
            return Err(CopySideError::Cancelled);
        }
        let n = match reader.read(buf) {
            Ok(n) => n,
            Err(e) => {
                fail_obs(obs_active);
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
            fail_obs(obs_active);
            return Err(CopySideError::Cancelled);
        }
        if let Err(e) = writer.write_all(&buf[..n]) {
            fail_obs(obs_active);
            if is_cancelled(cancel) {
                return Err(CopySideError::Cancelled);
            }
            return Err(CopySideError::Write(e));
        }
        crate::logging::work_progress::advance(n as u64);
        if obs_active {
            notify_extract_copy_chunk(&buf[..n]);
        }
        total += n as u64;
    }
    if obs_active {
        notify_extract_copy_eof();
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

std::thread_local! {
    static SLOT_DESIRED_TARGETS: std::cell::RefCell<Option<std::collections::HashMap<PathBuf, PathBuf>>> =
        const { std::cell::RefCell::new(None) };
}

struct SlotDesiredTargetsGuard;

impl SlotDesiredTargetsGuard {
    fn activate() -> Self {
        SLOT_DESIRED_TARGETS.with(|cell| {
            *cell.borrow_mut() = Some(std::collections::HashMap::new());
        });
        Self
    }

    fn finish(self) -> std::collections::HashMap<PathBuf, PathBuf> {
        let map = SLOT_DESIRED_TARGETS
            .with(|cell| cell.borrow_mut().take())
            .unwrap_or_default();
        std::mem::forget(self);
        map
    }
}

impl Drop for SlotDesiredTargetsGuard {
    fn drop(&mut self) {
        SLOT_DESIRED_TARGETS.with(|cell| {
            *cell.borrow_mut() = None;
        });
    }
}

pub(super) fn capture_slot_desired_targets<T, F: FnOnce() -> T>(
    f: F,
) -> (T, std::collections::HashMap<PathBuf, PathBuf>) {
    let guard = SlotDesiredTargetsGuard::activate();
    let out = f();
    let map = guard.finish();
    (out, map)
}

#[inline]
fn record_slot_desired_target(actual: &Path, desired: &Path) {
    SLOT_DESIRED_TARGETS.with(|cell| {
        if let Some(ref mut map) = *cell.borrow_mut() {
            if actual != desired {
                map.insert(actual.to_path_buf(), desired.to_path_buf());
            } else {
                map.remove(actual);
            }
        }
    });
}

fn create_unique_extract_file_raw(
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
        let cand = parent.join(fit_member_component(&cand_name).as_ref());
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
    let fallback = parent.join(fit_member_component(&fallback_name).as_ref());
    let f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&fallback)?;
    Ok((fallback, f))
}

pub(super) fn create_unique_extract_file_with_style(
    desired: &Path,
    style: ExtractCollisionStyle,
) -> std::io::Result<(PathBuf, File)> {
    let (actual, f) = create_unique_extract_file_raw(desired, style)?;
    record_slot_desired_target(&actual, desired);
    notify_extract_file_created(&actual);
    Ok((actual, f))
}

/// Atomically move `src` (already extracted on the same filesystem) to `desired` without
/// overwriting any existing file, applying the exact same collision suffix rules as
/// [`create_unique_extract_file_with_style`].
fn move_unique_extract_file_with_style(
    src: &Path,
    desired: &Path,
    style: ExtractCollisionStyle,
) -> std::io::Result<PathBuf> {
    let (actual_dst, placeholder) = create_unique_extract_file_raw(desired, style)?;
    drop(placeholder);
    if let Err(e) = std::fs::rename(src, &actual_dst) {
        let _ = std::fs::remove_file(&actual_dst);
        return Err(e);
    }
    Ok(actual_dst)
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

impl ArchiveFormat {
    pub(super) fn collision_style(self) -> ExtractCollisionStyle {
        match self {
            Self::Rar4 | Self::Rar5 => ExtractCollisionStyle::Parens,
            Self::Zip | Self::SevenZ | Self::Tar | Self::TarGz | Self::TarBz2 => {
                ExtractCollisionStyle::Underscore
            }
        }
    }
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

fn parse_dedup_counter(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes[0] == b'0' || !bytes.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<usize>().ok().filter(|&n| n >= 1)
}

fn parse_split_digits_min2(digits: &str) -> Option<u32> {
    if digits.len() < 2 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u32>().ok().filter(|&n| n >= 1)
}

fn parse_z_split_token(token: &str) -> Option<u32> {
    let bytes = token.as_bytes();
    if bytes.len() < 3 || !matches!(bytes[0], b'z' | b'Z') {
        return None;
    }
    parse_split_digits_min2(&token[1..])
}

/// Strip a `deduplicate_job_filename` numeric suffix `.N` (`N >= 1`, no leading zero) from a
/// split 7z, byte-split ZIP, or PKWARE `.zNN` split-ZIP volume filename:
/// - `<stem>.7z.<N>.<digits>` or `<stem>.7z.<digits>.<N>` -> `("<stem>.7z.<digits>", N)`
/// - `<stem>.zip.<N>.<digits>` or `<stem>.zip.<digits>.<N>` -> `("<stem>.zip.<digits>", N)`
/// - `<stem>.<N>.z<digits>` or `<stem>.z<digits>.<N>` -> `("<stem>.z<digits>", N)`
///
/// Preserves any leading directory prefix and requires `<digits>` to have `>= 2` ASCII digits
/// representing volume `>= 1` so ordinary `.01` vs `.001` widths are never confused with dedup copies.
pub fn strip_split_volume_dedup_suffix(filename: &str) -> Option<(String, usize)> {
    let (dir_prefix, leaf) = match filename.rfind(['/', '\\']) {
        Some(pos) => (&filename[..=pos], &filename[pos + 1..]),
        None => ("", filename),
    };
    let (before_last, last) = leaf.rsplit_once('.')?;
    if before_last.is_empty() || last.is_empty() {
        return None;
    }

    // 1. Primary `deduplicate_job_filename` form:
    //    - `<stem>.(7z|zip).<N>.<digits>`
    //    - `<stem>.<N>.z<digits>`
    if parse_split_digits_min2(last).is_some() {
        if let Some((base_with_ext, mid)) = before_last.rsplit_once('.') {
            if let Some(dedup_n) = parse_dedup_counter(mid) {
                if let Some((stem, ext)) = base_with_ext.rsplit_once('.') {
                    if !stem.is_empty()
                        && (ext.eq_ignore_ascii_case("7z") || ext.eq_ignore_ascii_case("zip"))
                    {
                        return Some((format!("{dir_prefix}{base_with_ext}.{last}"), dedup_n));
                    }
                }
            }
        }
    }
    if parse_z_split_token(last).is_some() {
        if let Some((stem, mid)) = before_last.rsplit_once('.') {
            if !stem.is_empty() {
                if let Some(dedup_n) = parse_dedup_counter(mid) {
                    return Some((format!("{dir_prefix}{stem}.{last}"), dedup_n));
                }
            }
        }
    }

    // 2. Trailing dedup form:
    //    - `<stem>.(7z|zip).<digits>.<N>`
    //    - `<stem>.z<digits>.<N>`
    if let Some(dedup_n) = parse_dedup_counter(last) {
        if let Some((base_or_stem, vol_tok)) = before_last.rsplit_once('.') {
            if parse_split_digits_min2(vol_tok).is_some() {
                if let Some((stem, ext)) = base_or_stem.rsplit_once('.') {
                    if !stem.is_empty()
                        && (ext.eq_ignore_ascii_case("7z") || ext.eq_ignore_ascii_case("zip"))
                    {
                        return Some((format!("{dir_prefix}{before_last}"), dedup_n));
                    }
                }
            }
            if !base_or_stem.is_empty() && parse_z_split_token(vol_tok).is_some() {
                return Some((format!("{dir_prefix}{before_last}"), dedup_n));
            }
        }
    }

    None
}

/// Parse a PKWARE split-ZIP companion filename (`<stem>.z01`..`<stem>.zNN`, plus dedup siblings
/// `<stem>.1.z01` / `<stem>.z01.1`), returning `(stem, volume_number, dedup_rank)`.
pub(crate) fn parse_z_split_volume_name(filename: &str) -> Option<(&str, u32, Option<usize>)> {
    let (before_last, last) = filename.rsplit_once('.')?;
    if before_last.is_empty() {
        return None;
    }
    if let Some(vol_num) = parse_z_split_token(last) {
        if let Some((stem, mid)) = before_last.rsplit_once('.') {
            if !stem.is_empty() {
                if let Some(dedup_n) = parse_dedup_counter(mid) {
                    return Some((stem, vol_num, Some(dedup_n)));
                }
            }
        }
        return Some((before_last, vol_num, None));
    }
    if let Some(dedup_n) = parse_dedup_counter(last) {
        let (stem, ztok) = before_last.rsplit_once('.')?;
        if !stem.is_empty() {
            if let Some(vol_num) = parse_z_split_token(ztok) {
                return Some((stem, vol_num, Some(dedup_n)));
            }
        }
    }
    None
}

pub(crate) fn parse_z_split_volume_path(path: &Path) -> Option<(&str, u32, Option<usize>)> {
    parse_z_split_volume_name(path.file_name()?.to_str()?)
}

/// Parsed multi-volume 7z filename (`<stem>.7z.<digits>`, 1-based volume numbering).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedSevenZVolume<'a> {
    pub stem: &'a str,
    pub volume_number: u32,
    pub suffix_width: usize,
}

fn match_7z_base_stem(before_digits: &str) -> Option<&str> {
    let bytes = before_digits.as_bytes();
    if bytes.len() <= 3 {
        return None;
    }
    let ext_start = bytes.len() - 3;
    if !bytes[ext_start..].eq_ignore_ascii_case(b".7z") {
        return None;
    }
    let stem = &before_digits[..ext_start];
    (!stem.is_empty()).then_some(stem)
}

/// Parse a split 7z volume filename such as `movie.7z.001`, `Archive.7Z.041`, or dedup siblings
/// `movie.7z.1.001` / `movie.7z.001.1`. Ordinary single-file `.7z` archives return `None`.
pub fn parse_7z_volume_name(filename: &str) -> Option<ParsedSevenZVolume<'_>> {
    let dot_idx = filename.rfind('.')?;
    let last = &filename[dot_idx + 1..];
    let before_last = &filename[..dot_idx];

    // Direct `<stem>.7z.<digits>`
    if !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit()) {
        if let Some(volume_number) = last.parse::<u32>().ok().filter(|&n| n >= 1) {
            if let Some(stem) = match_7z_base_stem(before_last) {
                return Some(ParsedSevenZVolume {
                    stem,
                    volume_number,
                    suffix_width: last.len(),
                });
            }
            // Dedup `<stem>.7z.<N>.<digits>` (`digits.len() >= 2`)
            if last.len() >= 2 {
                if let Some((base_7z, mid)) = before_last.rsplit_once('.') {
                    if parse_dedup_counter(mid).is_some() {
                        if let Some(stem) = match_7z_base_stem(base_7z) {
                            return Some(ParsedSevenZVolume {
                                stem,
                                volume_number,
                                suffix_width: last.len(),
                            });
                        }
                    }
                }
            }
        }
    }

    // Trailing dedup `<stem>.7z.<digits>.<N>` (`digits.len() >= 2`)
    if parse_dedup_counter(last).is_some() {
        let (base_7z, digits) = before_last.rsplit_once('.')?;
        let volume_number = parse_split_digits_min2(digits)?;
        let stem = match_7z_base_stem(base_7z)?;
        return Some(ParsedSevenZVolume {
            stem,
            volume_number,
            suffix_width: digits.len(),
        });
    }

    None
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

fn match_zip_base(base: &str) -> Option<&str> {
    let (stem, ext) = base.rsplit_once('.')?;
    (!stem.is_empty() && ext.eq_ignore_ascii_case("zip")).then_some(base)
}

/// Byte-split ZIP names (`.zip.01`, `.zip.001`, and dedup `.zip.1.001` / `.zip.001.1`),
/// not spanned `.z01` archives.
pub fn parse_zip_volume_path(path: &Path) -> Option<(&str, u32)> {
    let fname = path.file_name()?.to_str()?;
    let (before_last, last) = fname.rsplit_once('.')?;

    if let Some(number) = parse_split_digits_min2(last) {
        if let Some(base) = match_zip_base(before_last) {
            return Some((base, number));
        }
        if let Some((base_cand, mid)) = before_last.rsplit_once('.') {
            if parse_dedup_counter(mid).is_some() {
                if let Some(base) = match_zip_base(base_cand) {
                    return Some((base, number));
                }
            }
        }
    }

    if parse_dedup_counter(last).is_some() {
        let (base_cand, digits) = before_last.rsplit_once('.')?;
        let number = parse_split_digits_min2(digits)?;
        let base = match_zip_base(base_cand)?;
        return Some((base, number));
    }

    None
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
    let mut header = [0u8; 8];
    let mut opened = File::open(path).ok();
    let n = opened
        .as_mut()
        .and_then(|f| f.read(&mut header).ok())
        .unwrap_or(0);
    if opened.is_some()
        && path
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|name| is_appledouble(name, &header[..n]))
    {
        return None;
    }
    // Split 7z continuation volumes (`.7z.002`, `.7z.1.002`, ...) contain raw payload slices and
    // must never be misclassified as ZIP/RAR/TAR if their leading bytes happen to match another magic.
    if is_7z_continuation_volume(path) {
        return Some(ArchiveFormat::SevenZ);
    }
    if let Some(ref mut f) = opened {
        // A byte-split ZIP volume or continuation can start with arbitrary bytes.
        if parse_zip_volume_path(path).is_some() {
            return Some(ArchiveFormat::Zip);
        }
        if n >= 8 && &header[..8] == b"Rar!\x1a\x07\x01\x00" {
            return Some(ArchiveFormat::Rar5);
        }
        if (n >= 4 && &header[..4] == b"RE~^") || (n >= 7 && &header[..7] == b"Rar!\x1a\x07\x00") {
            return Some(ArchiveFormat::Rar4);
        }
        // PKWARE split-ZIP companion volumes (`.z01`..`.zNN`) are opened via `<stem>.zip` and
        // must not be treated as standalone entrypoints even if `.z01` starts with `PK\x03\x04`.
        // (Rolled-over legacy RAR `.z00`..`.z99` volumes were already matched by RAR magic above.)
        if parse_z_split_volume_path(path).is_some() {
            return None;
        }
        if n >= 4 && (&header[..4] == b"PK\x03\x04" || &header[..4] == b"PK\x05\x06") {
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
    if parse_z_split_volume_path(path).is_some() {
        return None;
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
    } else if lower.ends_with(".zip") || parse_zip_volume_path(path).is_some() {
        Some(ArchiveFormat::Zip)
    } else if lower.ends_with(".7z") || parse_7z_volume_name(&lower).is_some() {
        Some(ArchiveFormat::SevenZ)
    } else {
        None
    }
}

/// Archives made on Windows or macOS can contain names longer than the
/// 255-byte limit on common Linux filesystems. Preserve valid native names
/// and keep short compound extensions intact when shortening oversized
/// components, including generated collision names.
fn fit_member_component(name: &str) -> std::borrow::Cow<'_, str> {
    if name.len() <= 255
        || (cfg!(any(windows, target_os = "macos")) && name.encode_utf16().count() <= 255)
    {
        return std::borrow::Cow::Borrowed(name);
    }
    // Hash only the stem so members such as .part01.rar / .part02.rar
    // still have a common base name after extraction.
    let mut stem = name;
    for _ in 0..2 {
        let Some((base, ext)) = stem.rsplit_once('.') else {
            break;
        };
        if ext.len() > 24 {
            break;
        }
        stem = base;
    }
    let suffix = &name[stem.len()..];
    let hash = ring::digest::digest(&ring::digest::SHA256, stem.as_bytes());
    let tag = hex::encode(&hash.as_ref()[..8]);
    let cut = stem.floor_char_boundary(255 - 1 - tag.len() - suffix.len());
    std::borrow::Cow::Owned(format!("{}~{tag}{suffix}", &stem[..cut]))
}

/// Sanitize and validate an archive member path so it cannot escape `dest_dir`.
pub fn safe_join_extract_path(dest_dir: &Path, member: &str, flat: bool) -> Result<PathBuf> {
    let normalized = member.replace('\\', "/");
    let rel = Path::new(&normalized);
    let mut clean = PathBuf::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(c) => {
                // `normalized` came from a UTF-8 str; reject invalid components
                // before any shortening can hide them.
                let name = c
                    .to_str()
                    .filter(|s| !s.contains('\0'))
                    .ok_or_else(|| NzbError::Archive("Invalid archive member component".into()))?;
                clean.push(fit_member_component(name).as_ref());
            }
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
    pub preserve_rar_mtime: bool,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_unpack_multiset: Option<DirectUnpackMultiSetMeta>,
    #[serde(skip)]
    pub nested_par2_cache: Option<Arc<Mutex<NestedPar2Cache>>>,
}

impl ExtractReport {
    /// Move all extracted files recorded in this report from an isolated parallel staging slot
    /// directory `slot_dir` into `dest_dir` via same-filesystem `std::fs::rename`, resolving
    /// filename collisions against `desired_targets` (each member's original pre-collision target
    /// inside `slot_dir`) so intra-archive collisions (e.g. `flat_unpack` or duplicate member
    /// names) never accumulate compounded suffixes (`01_1_1.flac`) across archives, and updating
    /// `extracted_files`, `corrupt_files`, and `collision_renames` to match sequential extraction.
    pub fn relocate_from_slot_dir_with_desired(
        &mut self,
        slot_dir: &Path,
        dest_dir: &Path,
        desired_targets: &std::collections::HashMap<PathBuf, PathBuf>,
    ) -> Result<()> {
        let style = self.format.collision_style();
        let active_cache = self
            .nested_par2_cache
            .clone()
            .or_else(|| lookup_unpack_par2_cache(dest_dir).map(|(_, c)| c));
        let mut remapped: std::collections::HashMap<PathBuf, PathBuf> =
            std::collections::HashMap::with_capacity(self.extracted_files.len());
        let mut final_collisions = 0usize;

        for ef in &mut self.extracted_files {
            if !ef.is_file() {
                return Err(NzbError::Storage(format!(
                    "Extracted file disappeared during unpack: {}",
                    ef.file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "unknown".into())
                )));
            }
            let desired_in_slot = desired_targets
                .get(ef.as_path())
                .map(PathBuf::as_path)
                .unwrap_or(ef.as_path());
            let rel = desired_in_slot.strip_prefix(slot_dir).map_err(|_| {
                NzbError::Archive(format!(
                    "Extracted file '{}' is outside parallel staging slot '{}'",
                    ef.display(),
                    slot_dir.display()
                ))
            })?;
            let desired_dst = dest_dir.join(rel);
            let actual_dst = move_unique_extract_file_with_style(ef, &desired_dst, style)
                .map_err(map_write_io_error)?;
            if let Some(ref cache) = active_cache {
                cache
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .notify_slot_relocate(ef, &actual_dst);
            }
            if actual_dst != desired_dst {
                final_collisions += 1;
            }
            remapped.insert(ef.clone(), actual_dst.clone());
            *ef = actual_dst;
        }

        for cf in &mut self.corrupt_files {
            if let Some(new_path) = remapped.get(cf) {
                *cf = new_path.clone();
            }
        }
        self.collision_renames = final_collisions;
        Ok(())
    }

    pub fn relocate_from_slot_dir(&mut self, slot_dir: &Path, dest_dir: &Path) -> Result<()> {
        self.relocate_from_slot_dir_with_desired(
            slot_dir,
            dest_dir,
            &std::collections::HashMap::new(),
        )
    }
}

/// Completed per-set Direct Unpack staging slot metadata for selective post-processing reuse.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectUnpackCompletedSet {
    pub slot_dir: PathBuf,
    pub format: ArchiveFormat,
    pub source_volumes: Vec<PathBuf>,
    pub extracted_files: Vec<PathBuf>,
    #[serde(default)]
    pub desired_targets: std::collections::HashMap<PathBuf, PathBuf>,
    #[serde(default)]
    pub collision_renames: usize,
    pub used_password_source: Option<String>,
    pub encrypted: bool,
}

impl DirectUnpackCompletedSet {
    /// Remove this set's extracted files from `root_dir` (either deleting its isolated `.du_set_<k>`
    /// directory or unlinking its inline root files and pruning any empty ancestor subdirectories)
    /// without touching sibling `.du_set_*` slots, invalidating removed paths in any active
    /// [`NestedPar2Cache`].
    pub fn cleanup_on_disk(&self, root_dir: &Path) {
        self.cleanup_on_disk_with_cache(root_dir, None);
    }

    pub fn cleanup_on_disk_with_cache(
        &self,
        root_dir: &Path,
        cache: Option<&Arc<Mutex<NestedPar2Cache>>>,
    ) {
        let active_cache = cache
            .cloned()
            .or_else(|| lookup_unpack_par2_cache(root_dir).map(|(_, c)| c));
        if self.slot_dir != root_dir {
            if self.slot_dir.exists() {
                let _ = std::fs::remove_dir_all(&self.slot_dir);
            }
        } else {
            for ef in &self.extracted_files {
                let _ = std::fs::remove_file(ef);
                prune_empty_ancestors_up_to(ef.parent(), root_dir);
            }
        }
        if let Some(c) = active_cache {
            let mut guard = c.lock().unwrap_or_else(|e| e.into_inner());
            for ef in &self.extracted_files {
                guard.invalidate_path(ef);
            }
        }
    }

    /// Move an inline root set (`self.slot_dir == root_dir`) into an isolated `new_slot_dir`
    /// (`root_dir.join(".du_set_0")`) via same-filesystem `std::fs::rename`, preserving relative
    /// paths, `st_ino` inodes, `desired_targets`, and [`NestedPar2Cache`] stream verdicts so
    /// cross-set relocation can proceed in arbitrary post-processing entrypoint order.
    pub fn park_inline_root_to_slot(&mut self, root_dir: &Path, new_slot_dir: &Path) -> Result<()> {
        self.park_inline_root_to_slot_with_cache(root_dir, new_slot_dir, None)
    }

    pub fn park_inline_root_to_slot_with_cache(
        &mut self,
        root_dir: &Path,
        new_slot_dir: &Path,
        cache: Option<&Arc<Mutex<NestedPar2Cache>>>,
    ) -> Result<()> {
        if self.slot_dir != root_dir {
            return Ok(());
        }
        let active_cache = cache
            .cloned()
            .or_else(|| lookup_unpack_par2_cache(root_dir).map(|(_, c)| c));
        if new_slot_dir.exists() {
            let _ = std::fs::remove_dir_all(new_slot_dir);
        }
        std::fs::create_dir_all(new_slot_dir).map_err(map_write_io_error)?;

        let mut new_extracted = Vec::with_capacity(self.extracted_files.len());
        let mut new_desired = std::collections::HashMap::with_capacity(self.desired_targets.len());
        let mut old_parents = Vec::new();

        for old_ef in &self.extracted_files {
            let rel_actual = old_ef.strip_prefix(root_dir).map_err(|_| {
                NzbError::Archive(format!(
                    "Inline Direct Unpack file '{}' is outside unpack root '{}'",
                    old_ef.display(),
                    root_dir.display()
                ))
            })?;
            let new_ef = new_slot_dir.join(rel_actual);
            if let Some(p) = new_ef.parent() {
                std::fs::create_dir_all(p).map_err(map_write_io_error)?;
            }
            std::fs::rename(old_ef, &new_ef).map_err(map_write_io_error)?;
            if let Some(ref c) = active_cache {
                c.lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .notify_slot_relocate(old_ef, &new_ef);
            }
            if let Some(old_p) = old_ef.parent() {
                if old_p != root_dir {
                    old_parents.push(old_p.to_path_buf());
                }
            }
            if let Some(old_des) = self.desired_targets.get(old_ef) {
                let rel_des = old_des.strip_prefix(root_dir).map_err(|_| {
                    NzbError::Archive(format!(
                        "Inline Direct Unpack desired target '{}' is outside unpack root '{}'",
                        old_des.display(),
                        root_dir.display()
                    ))
                })?;
                new_desired.insert(new_ef.clone(), new_slot_dir.join(rel_des));
            }
            new_extracted.push(new_ef);
        }

        for old_p in old_parents {
            prune_empty_ancestors_up_to(Some(old_p.as_path()), root_dir);
        }

        self.slot_dir = new_slot_dir.to_path_buf();
        self.extracted_files = new_extracted;
        self.desired_targets = new_desired;
        Ok(())
    }
}

pub(super) fn prune_empty_ancestors_up_to(start: Option<&Path>, stop_at: &Path) {
    let mut cur = start;
    while let Some(d) = cur {
        if d == stop_at || !d.starts_with(stop_at) {
            break;
        }
        if d.file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n.starts_with(".du_set_"))
        {
            break;
        }
        let next = d.parent();
        if std::fs::remove_dir(d).is_err() {
            break;
        }
        cur = next;
    }
}

/// Multi-set Direct Unpack session outcome owned directly by [`ExtractReport`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DirectUnpackMultiSetMeta {
    pub unpack_dir: PathBuf,
    pub completed_sets: Vec<DirectUnpackCompletedSet>,
    pub aborted_sets_count: usize,
    pub had_partial_set_abort: bool,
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

pub(super) const MAX_ALT_VOLUME_RETRIES: usize = 16;

/// Build up to `cap` deduplicated alternate volume plans from per-slot ranked candidate lists
/// (where `ranked_slots[i][0]` is the highest-ranked candidate for slot `i`), excluding `primary`.
///
/// Order of candidate plans:
/// 1. `best_plan` (`ranked_slots[i][0]` across all slots)
/// 2. Single-slot substitutions from `primary` and from `best_plan`
/// 3. Bounded Cartesian combinations across differing slots when `2+` slots have alternates
pub(super) fn build_ranked_alternate_volume_plans(
    primary: &[PathBuf],
    ranked_slots: &[Vec<PathBuf>],
    cap: usize,
) -> (Vec<PathBuf>, Vec<Vec<PathBuf>>) {
    let diff_slot_indices: Vec<usize> = ranked_slots
        .iter()
        .enumerate()
        .filter(|(_, cands)| cands.len() > 1)
        .map(|(i, _)| i)
        .collect();
    if diff_slot_indices.is_empty() {
        return (primary.to_vec(), Vec::new());
    }

    let best_plan: Vec<PathBuf> = ranked_slots
        .iter()
        .filter_map(|cands| cands.first().cloned())
        .collect();

    let mut tried: HashSet<Vec<PathBuf>> = HashSet::new();
    tried.insert(primary.to_vec());
    let mut plans: Vec<Vec<PathBuf>> = Vec::new();
    let mut push_plan = |plan: Vec<PathBuf>| {
        if plans.len() < cap && tried.insert(plan.clone()) {
            plans.push(plan);
        }
    };

    push_plan(best_plan.clone());

    for &slot_idx in &diff_slot_indices {
        for cand in &ranked_slots[slot_idx] {
            let mut from_primary = primary.to_vec();
            from_primary[slot_idx] = cand.clone();
            push_plan(from_primary);

            let mut from_best = best_plan.clone();
            from_best[slot_idx] = cand.clone();
            push_plan(from_best);
        }
    }
    drop(push_plan);

    if plans.len() < cap && diff_slot_indices.len() >= 2 {
        fn gen_combos(
            diff_pos: usize,
            diff_slot_indices: &[usize],
            ranked_slots: &[Vec<PathBuf>],
            cur: &mut Vec<PathBuf>,
            tried: &mut HashSet<Vec<PathBuf>>,
            plans: &mut Vec<Vec<PathBuf>>,
            cap: usize,
        ) {
            if plans.len() >= cap {
                return;
            }
            if diff_pos == diff_slot_indices.len() {
                if tried.insert(cur.clone()) {
                    plans.push(cur.clone());
                }
                return;
            }
            let slot_idx = diff_slot_indices[diff_pos];
            for cand in &ranked_slots[slot_idx] {
                if plans.len() >= cap {
                    return;
                }
                cur[slot_idx] = cand.clone();
                gen_combos(
                    diff_pos + 1,
                    diff_slot_indices,
                    ranked_slots,
                    cur,
                    tried,
                    plans,
                    cap,
                );
            }
        }
        let mut cur = best_plan.clone();
        gen_combos(
            0,
            &diff_slot_indices,
            ranked_slots,
            &mut cur,
            &mut tried,
            &mut plans,
            cap,
        );
    }

    (best_plan, plans)
}

/// Rank each slot by placing its largest on-disk candidate first, then generate up to `cap`
/// alternate volume plans via [`build_ranked_alternate_volume_plans`].
pub(super) fn build_alternate_volume_plans(
    slots: &[Vec<PathBuf>],
    cap: usize,
) -> (Vec<PathBuf>, Vec<Vec<PathBuf>>) {
    let primary: Vec<PathBuf> = slots.iter().map(|s| s[0].clone()).collect();
    let ranked_slots: Vec<Vec<PathBuf>> = slots
        .iter()
        .map(|cands| {
            if cands.len() <= 1 {
                return cands.clone();
            }
            let best = cands
                .iter()
                .max_by_key(|p| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0))
                .cloned()
                .unwrap_or_else(|| cands[0].clone());
            let mut ordered = Vec::with_capacity(cands.len());
            ordered.push(best.clone());
            for c in cands {
                if *c != best {
                    ordered.push(c.clone());
                }
            }
            ordered
        })
        .collect();
    build_ranked_alternate_volume_plans(&primary, &ranked_slots, cap)
}

/// Shared primary + dedup-alternate volume fallback + `keep_broken` final-attempt driver used by
/// RAR, 7z, and ZIP multi-volume extractors.
#[allow(clippy::too_many_arguments)]
pub(super) fn extract_with_alternate_volume_fallback(
    primary: &[PathBuf],
    has_alternates: bool,
    options: ExtractOptions,
    cancel: Option<&AtomicBool>,
    should_retry_primary: impl FnOnce(&ExtractOutcome) -> bool,
    build_alt_plans: impl FnOnce() -> Result<(Vec<PathBuf>, Vec<Vec<PathBuf>>)>,
    mut run_plan: impl FnMut(&[PathBuf], ExtractOptions) -> Result<ExtractOutcome>,
    mut on_alt_success: impl FnMut(usize, &[PathBuf]),
) -> Result<ExtractOutcome> {
    if !has_alternates {
        return run_plan(primary, options);
    }

    // Run primary cleanly (`keep_broken: false`) first so a damaged primary never leaves partial
    // files in `dest_dir` before intact alternate volume candidates are tried.
    let clean_opts = ExtractOptions {
        keep_broken: false,
        ..options
    };
    let primary_outcome = run_plan(primary, clean_opts)?;
    if matches!(primary_outcome, ExtractOutcome::Success(_)) {
        return Ok(primary_outcome);
    }
    if !should_retry_primary(&primary_outcome) {
        return Ok(primary_outcome);
    }

    let (best_plan, alt_plans) = build_alt_plans()?;
    for (attempt_idx, plan) in alt_plans.iter().enumerate() {
        check_cancelled(cancel)?;
        let outcome = run_plan(plan, clean_opts)?;
        if matches!(outcome, ExtractOutcome::Success(_)) {
            on_alt_success(attempt_idx, plan);
            return Ok(outcome);
        }
    }

    if options.keep_broken {
        let fallback = if best_plan.is_empty() {
            primary
        } else {
            best_plan.as_slice()
        };
        return run_plan(fallback, options);
    }

    Ok(primary_outcome)
}
