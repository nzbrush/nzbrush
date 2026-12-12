use super::io_helpers::{
    check_cancelled, copy_cancellable_tracked, create_unique_extract_file, is_cancelled,
    map_write_io_error, safe_join_extract_path, strip_split_volume_dedup_suffix, ArchiveFormat,
    CancellableReader, CancellableWriter, CopySideError, ExtractOptions, ExtractOutcome,
    ExtractReport, PasswordCandidate, COPY_CHUNK_BYTES,
};
use crate::error::{NzbError, Result};
use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::io::{BufReader, BufWriter, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

const SEVEN_Z_SIGNATURE: [u8; 6] = [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C];
const SIGNATURE_HEADER_SIZE: u64 = 32;
const HEADER_CRC_CHUNK_BYTES: usize = 64 * 1024;

pub use super::io_helpers::{
    is_7z_continuation_volume, parse_7z_volume_name, parse_7z_volume_path, ParsedSevenZVolume,
};

fn sevenz_dedup_rank(path: &Path) -> usize {
    path.file_name()
        .and_then(|s| s.to_str())
        .and_then(strip_split_volume_dedup_suffix)
        .map_or(0, |(_, rank)| rank)
}

/// Group split 7z volumes by `(parent_dir, stem_lowercase)` and return a deterministic
/// representative entrypoint per set (`.001` when present, otherwise the lowest-numbered
/// existing volume so extraction surfaces a clear missing-first-volume error).
///
/// Ordinary single-file `.7z` paths (and magic-detected obfuscated 7z files) are returned
/// individually in their original relative order.
pub fn select_7z_entrypoints(sevenz_files: &[PathBuf]) -> Vec<PathBuf> {
    let any_exists = sevenz_files.iter().any(|p| p.exists());
    type SevenZGroupMap = BTreeMap<(PathBuf, String), Vec<(u32, usize, PathBuf)>>;
    let mut order: Vec<Option<(PathBuf, String)>> = Vec::new();
    let mut singles: Vec<(usize, PathBuf)> = Vec::new();
    let mut groups: SevenZGroupMap = BTreeMap::new();
    let mut seen_groups: HashSet<(PathBuf, String)> = HashSet::new();
    let mut seen_singles: HashSet<PathBuf> = HashSet::new();

    for path in sevenz_files {
        if any_exists && !path.exists() {
            continue;
        }
        if let Some(parsed) = parse_7z_volume_path(path) {
            let parent = path.parent().unwrap_or_else(|| Path::new("")).to_path_buf();
            let key = (parent, parsed.stem.to_ascii_lowercase());
            if seen_groups.insert(key.clone()) {
                order.push(Some(key.clone()));
            }
            let entry = groups.entry(key).or_default();
            if !entry.iter().any(|(_, _, existing)| existing == path) {
                entry.push((parsed.volume_number, sevenz_dedup_rank(path), path.clone()));
            }
        } else if seen_singles.insert(path.clone()) {
            let slot = order.len();
            order.push(None);
            singles.push((slot, path.clone()));
        }
    }

    let mut single_iter = singles.into_iter().peekable();
    let mut out = Vec::with_capacity(order.len());
    for (idx, item) in order.into_iter().enumerate() {
        match item {
            None => {
                if let Some((slot, path)) = single_iter.peek() {
                    if *slot == idx {
                        out.push(path.clone());
                        single_iter.next();
                    }
                }
            }
            Some(key) => {
                if let Some(mut vols) = groups.remove(&key) {
                    vols.sort_by(|a, b| {
                        a.0.cmp(&b.0)
                            .then_with(|| a.1.cmp(&b.1))
                            .then_with(|| a.2.cmp(&b.2))
                    });
                    if let Some((_, _, first)) = vols.into_iter().next() {
                        out.push(first);
                    }
                }
            }
        }
    }
    out
}

const MAX_DISPLAYED_MISSING_RANGES: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SevenZVolumeSetError {
    MissingFirstVolume {
        archive_name: String,
        expected_first: String,
        lowest_present: u32,
    },
    MissingVolumes {
        archive_name: String,
        missing_ranges: Vec<(u32, u32)>,
        max_volume: u32,
    },
    DuplicateVolume {
        archive_name: String,
        volume_number: u32,
        names: Vec<String>,
    },
}

impl std::fmt::Display for SevenZVolumeSetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingFirstVolume {
                archive_name,
                expected_first,
                lowest_present,
            } => write!(
                f,
                "7z archive '{archive_name}' is missing first volume '{expected_first}' (lowest present volume is {lowest_present})"
            ),
            Self::MissingVolumes {
                archive_name,
                missing_ranges,
                max_volume,
            } => {
                let total_missing: u64 =
                    missing_ranges.iter().fold(0u64, |acc, &(start, end)| {
                        if end >= start {
                            acc.saturating_add(u64::from(end) - u64::from(start) + 1)
                        } else {
                            acc
                        }
                    });
                let mut shown: Vec<String> = missing_ranges
                    .iter()
                    .take(MAX_DISPLAYED_MISSING_RANGES)
                    .map(|&(start, end)| {
                        if start == end {
                            start.to_string()
                        } else {
                            format!("{start}..={end}")
                        }
                    })
                    .collect();
                let omitted = missing_ranges
                    .len()
                    .saturating_sub(MAX_DISPLAYED_MISSING_RANGES);
                if omitted > 0 {
                    shown.push(format!("... (+{omitted} more gap(s))"));
                }
                write!(
                    f,
                    "7z archive '{archive_name}' is missing volume(s) {} ({total_missing} total missing; present through volume {max_volume})",
                    shown.join(", ")
                )
            }
            Self::DuplicateVolume {
                archive_name,
                volume_number,
                names,
            } => write!(
                f,
                "7z archive '{archive_name}' has duplicate volume {volume_number}: {}",
                names.join(", ")
            ),
        }
    }
}

fn discover_7z_volume_slots(
    entrypoint: &Path,
    all_dir_files: &[PathBuf],
) -> std::result::Result<(Vec<Vec<PathBuf>>, Vec<PathBuf>), SevenZVolumeSetError> {
    let Some(ep_parsed) = parse_7z_volume_path(entrypoint) else {
        let single = entrypoint.to_path_buf();
        return Ok((vec![vec![single.clone()]], vec![single]));
    };

    let ep_dir = entrypoint.parent();
    let archive_name = format!("{}.7z", ep_parsed.stem);
    let any_existing = entrypoint.exists()
        || all_dir_files.iter().any(|p| {
            p.parent() == ep_dir
                && p.exists()
                && parse_7z_volume_path(p)
                    .is_some_and(|pv| pv.stem.eq_ignore_ascii_case(ep_parsed.stem))
        });

    let mut seen_paths: HashSet<PathBuf> = HashSet::new();
    let mut by_number: BTreeMap<u32, Vec<(usize, PathBuf)>> = BTreeMap::new();
    let mut min_width = ep_parsed.suffix_width;

    let mut consider = |p: &Path| {
        if p.parent() != ep_dir {
            return;
        }
        if any_existing && !p.exists() {
            return;
        }
        let Some(parsed) = parse_7z_volume_path(p) else {
            return;
        };
        if !parsed.stem.eq_ignore_ascii_case(ep_parsed.stem) {
            return;
        }
        if seen_paths.insert(p.to_path_buf()) {
            min_width = min_width.max(parsed.suffix_width);
            by_number
                .entry(parsed.volume_number)
                .or_default()
                .push((sevenz_dedup_rank(p), p.to_path_buf()));
        }
    };

    for p in all_dir_files {
        consider(p);
    }
    consider(entrypoint);

    for (&vol_num, cands) in &mut by_number {
        cands.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let primaries: Vec<&PathBuf> = cands
            .iter()
            .filter(|(rank, _)| *rank == 0)
            .map(|(_, p)| p)
            .collect();
        if primaries.len() > 1 {
            let names = primaries
                .iter()
                .map(|p| {
                    p.file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_else(|| p.display().to_string())
                })
                .collect();
            return Err(SevenZVolumeSetError::DuplicateVolume {
                archive_name,
                volume_number: vol_num,
                names,
            });
        }
    }

    let (&min_vol, _) = by_number.iter().next().expect("entrypoint always present");
    let (&max_vol, _) = by_number
        .iter()
        .next_back()
        .expect("entrypoint always present");

    if min_vol > 1 {
        let width = min_width.max(3);
        let expected_first = format!("{archive_name}.{:0width$}", 1);
        return Err(SevenZVolumeSetError::MissingFirstVolume {
            archive_name,
            expected_first,
            lowest_present: min_vol,
        });
    }

    let mut missing_ranges = Vec::new();
    let mut prev = 0u32;
    for &vol in by_number.keys() {
        if vol > prev + 1 {
            missing_ranges.push((prev + 1, vol - 1));
        }
        prev = vol;
    }
    if !missing_ranges.is_empty() {
        return Err(SevenZVolumeSetError::MissingVolumes {
            archive_name,
            missing_ranges,
            max_volume: max_vol,
        });
    }

    let mut slots = Vec::with_capacity(by_number.len());
    let mut all_source_volumes = Vec::new();
    for cands in by_number.into_values() {
        let paths: Vec<PathBuf> = cands.into_iter().map(|(_, p)| p).collect();
        all_source_volumes.extend(paths.iter().cloned());
        slots.push(paths);
    }
    Ok((slots, all_source_volumes))
}

/// Discover and validate all volumes belonging to the 7z archive identified by `entrypoint`,
/// using the caller-provided file list `all_dir_files`.
///
/// Ordinary `.7z` files (and non-split files) resolve to a single-element slice `[entrypoint]`.
/// Split `.7z.001`..`.7z.NNN` volumes are matched in the same directory with the same base name
/// (ASCII case-insensitive), sorted numerically, and checked for missing first volume, gaps,
/// and duplicate volume numbers.
pub fn discover_7z_volumes(
    entrypoint: &Path,
    all_dir_files: &[PathBuf],
) -> std::result::Result<Vec<PathBuf>, SevenZVolumeSetError> {
    let (slots, _) = discover_7z_volume_slots(entrypoint, all_dir_files)?;
    Ok(slots.into_iter().map(|mut v| v.remove(0)).collect())
}

#[derive(Debug)]
pub(super) enum VolumeReadFault {
    Io { kind: ErrorKind, message: String },
    PrematureEof(String),
}

impl VolumeReadFault {
    pub(super) fn to_io_error(&self) -> std::io::Error {
        match self {
            Self::Io { kind, message } => std::io::Error::new(*kind, message.clone()),
            Self::PrematureEof(msg) => std::io::Error::new(ErrorKind::UnexpectedEof, msg.clone()),
        }
    }
}

/// Seekable reader presenting a sequence of split archive volumes as one contiguous
/// byte stream. Opens at most one volume file handle at a time and records any
/// underlying I/O or premature-EOF fault so higher layers can distinguish disk/truncation
/// errors from password mismatches.
pub(crate) struct MultiVolumeReader {
    volumes: Vec<PathBuf>,
    starts: Vec<u64>,
    ends: Vec<u64>,
    total_len: u64,
    pos: u64,
    open: Option<(usize, File, u64)>,
    fault: Arc<Mutex<Option<VolumeReadFault>>>,
    eof_reached: Arc<AtomicBool>,
}

impl MultiVolumeReader {
    pub(crate) fn open(volumes: &[PathBuf]) -> std::io::Result<Self> {
        let mut starts = Vec::with_capacity(volumes.len());
        let mut ends = Vec::with_capacity(volumes.len());
        let mut total_len = 0u64;
        for path in volumes {
            let meta = std::fs::metadata(path)?;
            if !meta.is_file() {
                return Err(std::io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("Archive volume is not a regular file: {}", path.display()),
                ));
            }
            let len = meta.len();
            let end = total_len.checked_add(len).ok_or_else(|| {
                std::io::Error::new(ErrorKind::InvalidData, "Combined volume length overflow")
            })?;
            starts.push(total_len);
            ends.push(end);
            total_len = end;
        }
        Ok(Self {
            volumes: volumes.to_vec(),
            starts,
            ends,
            total_len,
            pos: 0,
            open: None,
            fault: Arc::new(Mutex::new(None)),
            eof_reached: Arc::new(AtomicBool::new(false)),
        })
    }

    pub(crate) fn total_len(&self) -> u64 {
        self.total_len
    }

    pub(super) fn volume_starts(&self) -> &[u64] {
        &self.starts
    }

    pub(super) fn fault_handle(&self) -> Arc<Mutex<Option<VolumeReadFault>>> {
        Arc::clone(&self.fault)
    }

    pub(super) fn eof_flag_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.eof_reached)
    }

    pub(super) fn clear_eof_flag(&self) {
        self.eof_reached.store(false, Ordering::Relaxed);
    }

    pub(super) fn mark_eof_reached(&self) {
        self.eof_reached.store(true, Ordering::Relaxed);
    }

    fn record_io_fault(&self, path: &Path, err: &std::io::Error) {
        let mut guard = self.fault.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            *guard = Some(VolumeReadFault::Io {
                kind: err.kind(),
                message: format!("{}: {err}", path.display()),
            });
        }
    }

    fn record_premature_eof(&self, path: &Path, expected_len: u64, at_offset: u64) {
        let mut guard = self.fault.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            *guard = Some(VolumeReadFault::PrematureEof(format!(
                "Archive volume '{}' ended early at offset {at_offset} (expected {expected_len} bytes)",
                path.file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| path.display().to_string())
            )));
        }
    }

    fn ensure_open_at(&mut self, idx: usize, local_offset: u64) -> std::io::Result<()> {
        let need_open = match self.open {
            Some((cur_idx, _, _)) => cur_idx != idx,
            None => true,
        };
        if need_open {
            self.open = None;
            let path = &self.volumes[idx];
            let file = match File::open(path) {
                Ok(f) => f,
                Err(e) => {
                    self.record_io_fault(path, &e);
                    return Err(e);
                }
            };
            self.open = Some((idx, file, 0));
        }
        let path = &self.volumes[idx];
        if let Some((_, ref mut file, ref mut open_pos)) = self.open {
            if *open_pos != local_offset {
                if let Err(e) = file.seek(SeekFrom::Start(local_offset)) {
                    self.record_io_fault(path, &e);
                    return Err(e);
                }
                *open_pos = local_offset;
            }
        }
        Ok(())
    }
}

impl Read for MultiVolumeReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.pos >= self.total_len {
            self.mark_eof_reached();
            return Ok(0);
        }
        let idx = self.ends.partition_point(|&end| end <= self.pos);
        if idx >= self.volumes.len() {
            self.mark_eof_reached();
            return Ok(0);
        }
        let local_offset = self.pos - self.starts[idx];
        let remaining_in_vol = self.ends[idx] - self.pos;
        let to_read = (buf.len() as u64).min(remaining_in_vol) as usize;
        if to_read == 0 {
            return Ok(0);
        }

        self.ensure_open_at(idx, local_offset)?;
        let path = &self.volumes[idx];
        let expected_vol_len = self.ends[idx] - self.starts[idx];

        loop {
            let read_res = match self.open {
                Some((_, ref mut file, _)) => file.read(&mut buf[..to_read]),
                None => unreachable!("ensure_open_at guarantees open file"),
            };
            match read_res {
                Ok(0) => {
                    self.record_premature_eof(path, expected_vol_len, local_offset);
                    return Err(std::io::Error::new(
                        ErrorKind::UnexpectedEof,
                        format!(
                            "Archive volume '{}' ended early at offset {local_offset} (expected {expected_vol_len} bytes)",
                            path.display()
                        ),
                    ));
                }
                Ok(n) => {
                    self.pos += n as u64;
                    if let Some((_, _, ref mut open_pos)) = self.open {
                        *open_pos += n as u64;
                    }
                    return Ok(n);
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => {
                    self.record_io_fault(path, &e);
                    return Err(e);
                }
            }
        }
    }
}

impl Seek for MultiVolumeReader {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        let target = match pos {
            SeekFrom::Start(off) => off,
            SeekFrom::End(delta) => checked_seek_offset(self.total_len, delta)?,
            SeekFrom::Current(delta) => checked_seek_offset(self.pos, delta)?,
        };
        self.pos = target;
        Ok(self.pos)
    }
}

fn checked_seek_offset(base: u64, delta: i64) -> std::io::Result<u64> {
    if delta >= 0 {
        base.checked_add(delta as u64).ok_or_else(|| {
            std::io::Error::new(ErrorKind::InvalidInput, "Archive seek offset overflow")
        })
    } else {
        let abs = delta.unsigned_abs();
        base.checked_sub(abs).ok_or_else(|| {
            std::io::Error::new(
                ErrorKind::InvalidInput,
                "cannot seek before start of archive",
            )
        })
    }
}

enum SevenZPrecheck {
    /// Structure verified (or zeroed start header eligible for `sevenz-rust` end-header recovery).
    Ok,
    /// Structural corruption or tail truncation detected before decryption.
    Corrupt(String),
}

fn precheck_7z_structure(
    volumes: &[PathBuf],
    cancel: Option<&AtomicBool>,
) -> Result<SevenZPrecheck> {
    check_cancelled(cancel)?;
    let mut reader = MultiVolumeReader::open(volumes)?;
    let fault = reader.fault_handle();
    let total_len = reader.total_len();

    if total_len < SIGNATURE_HEADER_SIZE {
        if total_len >= SEVEN_Z_SIGNATURE.len() as u64 {
            let mut sig = [0u8; 6];
            if let Err(e) = reader.read_exact(&mut sig) {
                return map_precheck_read_err(e, &fault, cancel);
            }
            if sig != SEVEN_Z_SIGNATURE {
                return Ok(SevenZPrecheck::Corrupt(
                    "7z archive has invalid signature".into(),
                ));
            }
        }
        return Ok(SevenZPrecheck::Corrupt(format!(
            "7z archive is truncated ({total_len} bytes < {SIGNATURE_HEADER_SIZE}-byte start header)"
        )));
    }

    let mut hdr = [0u8; SIGNATURE_HEADER_SIZE as usize];
    if let Err(e) = reader.read_exact(&mut hdr) {
        return map_precheck_read_err(e, &fault, cancel);
    }

    if hdr[..6] != SEVEN_Z_SIGNATURE {
        return Ok(SevenZPrecheck::Corrupt(
            "7z archive has invalid signature".into(),
        ));
    }
    let version_major = hdr[6];
    let version_minor = hdr[7];
    if version_major != 0 {
        return Ok(SevenZPrecheck::Corrupt(format!(
            "7z archive has unsupported version {version_major}.{version_minor}"
        )));
    }

    let start_header_crc = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
    let start_header_body = &hdr[12..32];

    // Preserve `sevenz-rust`'s recovery path for zeroed start headers (`try_to_locale_end_header`).
    if start_header_crc == 0 && start_header_body.iter().all(|&b| b == 0) {
        return Ok(SevenZPrecheck::Ok);
    }

    let computed_start_crc = crc32fast::hash(start_header_body);
    if computed_start_crc != start_header_crc {
        return Ok(SevenZPrecheck::Corrupt(format!(
            "7z start header CRC mismatch (expected {start_header_crc:#010x}, computed {computed_start_crc:#010x})"
        )));
    }

    let next_header_offset = u64::from_le_bytes(start_header_body[0..8].try_into().unwrap());
    let next_header_size = u64::from_le_bytes(start_header_body[8..16].try_into().unwrap());
    let next_header_crc = u32::from_le_bytes(start_header_body[16..20].try_into().unwrap());

    let Some(next_header_start) = SIGNATURE_HEADER_SIZE.checked_add(next_header_offset) else {
        return Ok(SevenZPrecheck::Corrupt(
            "7z header offset overflow (corrupted start header)".into(),
        ));
    };
    let Some(next_header_end) = next_header_start.checked_add(next_header_size) else {
        return Ok(SevenZPrecheck::Corrupt(
            "7z header size overflow (corrupted start header)".into(),
        ));
    };

    if next_header_end > total_len {
        return Ok(SevenZPrecheck::Corrupt(format!(
            "7z archive tail is incomplete/truncated: header ends at byte {next_header_end}, but only {total_len} bytes are available across {} volume(s)",
            volumes.len()
        )));
    }

    if next_header_size > 0 {
        if let Err(e) = reader.seek(SeekFrom::Start(next_header_start)) {
            return map_precheck_read_err(e, &fault, cancel);
        }
        let mut hasher = crc32fast::Hasher::new();
        let mut remaining = next_header_size;
        let mut buf = vec![0u8; (remaining as usize).min(HEADER_CRC_CHUNK_BYTES)];
        while remaining > 0 {
            check_cancelled(cancel)?;
            let want = (remaining as usize).min(buf.len());
            match reader.read(&mut buf[..want]) {
                Ok(0) => {
                    return Ok(SevenZPrecheck::Corrupt(format!(
                        "7z archive tail is truncated while reading header ({remaining} byte(s) short)"
                    )));
                }
                Ok(n) => {
                    hasher.update(&buf[..n]);
                    remaining -= n as u64;
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return map_precheck_read_err(e, &fault, cancel),
            }
        }
        let computed_next_crc = hasher.finalize();
        if computed_next_crc != next_header_crc {
            return Ok(SevenZPrecheck::Corrupt(format!(
                "7z next header CRC mismatch (expected {next_header_crc:#010x}, computed {computed_next_crc:#010x})"
            )));
        }
    }

    Ok(SevenZPrecheck::Ok)
}

fn map_precheck_read_err(
    err: std::io::Error,
    fault: &Arc<Mutex<Option<VolumeReadFault>>>,
    cancel: Option<&AtomicBool>,
) -> Result<SevenZPrecheck> {
    if is_cancelled(cancel) {
        return Err(NzbError::Cancelled);
    }
    let taken = fault.lock().unwrap_or_else(|e| e.into_inner()).take();
    match taken {
        Some(VolumeReadFault::PrematureEof(msg)) => Ok(SevenZPrecheck::Corrupt(msg)),
        Some(f @ VolumeReadFault::Io { .. }) => Err(NzbError::Io(f.to_io_error())),
        None if err.kind() == ErrorKind::UnexpectedEof => Ok(SevenZPrecheck::Corrupt(format!(
            "7z archive is truncated: {err}"
        ))),
        None => Err(NzbError::Io(err)),
    }
}

fn format_7z_error(err: &sevenz_rust::Error) -> String {
    match err {
        sevenz_rust::Error::BadSignature(_) => "7z archive has invalid signature".into(),
        sevenz_rust::Error::UnsupportedVersion { major, minor } => {
            format!("7z archive has unsupported version {major}.{minor}")
        }
        sevenz_rust::Error::ChecksumVerificationFailed => {
            "7z checksum verification failed (corrupted data)".into()
        }
        sevenz_rust::Error::NextHeaderCrcMismatch => {
            "7z next header CRC mismatch (corrupted header)".into()
        }
        sevenz_rust::Error::UnsupportedCompressionMethod(m) => {
            format!("7z unsupported compression method: {m}")
        }
        sevenz_rust::Error::Unsupported(m) => format!("7z unsupported feature: {m}"),
        sevenz_rust::Error::MaybeBadPassword(_) => "7z decryption or integrity check failed".into(),
        other => format!("7z error: {other}"),
    }
}

struct Crc32Writer<W> {
    inner: W,
    hasher: Option<crc32fast::Hasher>,
}

impl<W> Crc32Writer<W> {
    fn new(inner: W, compute_crc: bool) -> Self {
        Self {
            inner,
            hasher: compute_crc.then(crc32fast::Hasher::new),
        }
    }

    fn finalize_crc(&mut self) -> Option<u32> {
        self.hasher.take().map(|h| h.finalize())
    }
}

impl<W: Write> Write for Crc32Writer<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        if let Some(ref mut h) = self.hasher {
            h.update(&buf[..n]);
        }
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

pub(super) fn build_alternate_volume_plans(
    slots: &[Vec<PathBuf>],
    cap: usize,
) -> Vec<Vec<PathBuf>> {
    let primary: Vec<PathBuf> = slots.iter().map(|s| s[0].clone()).collect();
    let best: Vec<PathBuf> = slots
        .iter()
        .map(|cands| {
            cands
                .iter()
                .max_by_key(|p| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0))
                .cloned()
                .unwrap_or_else(|| cands[0].clone())
        })
        .collect();

    let mut tried: HashSet<Vec<PathBuf>> = HashSet::new();
    tried.insert(primary.clone());
    let mut plans = Vec::new();
    let mut push = |plan: Vec<PathBuf>| {
        if plans.len() < cap && tried.insert(plan.clone()) {
            plans.push(plan);
        }
    };
    push(best.clone());
    for (slot_idx, cands) in slots.iter().enumerate() {
        if cands.len() <= 1 {
            continue;
        }
        for cand in cands {
            let mut from_prim = primary.clone();
            from_prim[slot_idx] = cand.clone();
            push(from_prim);

            let mut from_best = best.clone();
            from_best[slot_idx] = cand.clone();
            push(from_best);
        }
    }
    plans
}

/// Extract a single-volume (`.7z`) or multi-volume (`.7z.001`..`.7z.NNN`) 7z archive.
pub(super) fn extract_7z_volumes(
    first_volume: &Path,
    all_dir_files: &[PathBuf],
    dest_dir: &Path,
    options: ExtractOptions,
    passwords: &[PasswordCandidate],
    cancel: Option<&AtomicBool>,
) -> Result<ExtractOutcome> {
    check_cancelled(cancel)?;

    let (slots, all_source_volumes) = match discover_7z_volume_slots(first_volume, all_dir_files) {
        Ok(res) => res,
        Err(err) => return Ok(ExtractOutcome::Corrupt(err.to_string())),
    };

    let primary: Vec<PathBuf> = slots.iter().map(|s| s[0].clone()).collect();
    let has_alternates = slots.iter().any(|s| s.len() > 1);
    if !has_alternates {
        return extract_7z_plan(
            &primary,
            &all_source_volumes,
            dest_dir,
            options,
            passwords,
            cancel,
        );
    }

    let clean_opts = ExtractOptions {
        flat: options.flat,
        keep_broken: false,
    };
    let primary_outcome = extract_7z_plan(
        &primary,
        &all_source_volumes,
        dest_dir,
        clean_opts,
        passwords,
        cancel,
    )?;
    if !matches!(primary_outcome, ExtractOutcome::Corrupt(_)) {
        return Ok(primary_outcome);
    }

    let alt_plans = build_alternate_volume_plans(&slots, 16);
    for plan in &alt_plans {
        check_cancelled(cancel)?;
        let outcome = extract_7z_plan(
            plan,
            &all_source_volumes,
            dest_dir,
            clean_opts,
            passwords,
            cancel,
        )?;
        if matches!(outcome, ExtractOutcome::Success(_)) {
            return Ok(outcome);
        }
    }

    if options.keep_broken {
        let fallback_plan = alt_plans.first().unwrap_or(&primary);
        return extract_7z_plan(
            fallback_plan,
            &all_source_volumes,
            dest_dir,
            options,
            passwords,
            cancel,
        );
    }

    Ok(primary_outcome)
}

fn collect_kept_7z_files(
    extracted: &[PathBuf],
    completed: &HashSet<PathBuf>,
) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut kept = Vec::new();
    for p in extracted {
        if completed.contains(p) {
            if p.is_file() {
                kept.push(p.clone());
            }
            continue;
        }
        if let Ok(m) = std::fs::metadata(p) {
            if m.is_file() && m.len() > 0 {
                kept.push(p.clone());
            } else if m.len() == 0 {
                let _ = std::fs::remove_file(p);
            }
        }
    }
    kept.sort();
    let corrupt_files = kept
        .iter()
        .filter(|p| !completed.contains(*p))
        .cloned()
        .collect();
    (kept, corrupt_files)
}

fn extract_7z_plan(
    volumes: &[PathBuf],
    all_source_volumes: &[PathBuf],
    dest_dir: &Path,
    options: ExtractOptions,
    passwords: &[PasswordCandidate],
    cancel: Option<&AtomicBool>,
) -> Result<ExtractOutcome> {
    check_cancelled(cancel)?;

    match precheck_7z_structure(volumes, cancel)? {
        SevenZPrecheck::Ok => {}
        SevenZPrecheck::Corrupt(reason) => return Ok(ExtractOutcome::Corrupt(reason)),
    }

    struct SevenZRunFailure {
        err: sevenz_rust::Error,
        cancelled: bool,
        write_err: Option<std::io::Error>,
        reader_fault: Option<VolumeReadFault>,
        extracted: Vec<PathBuf>,
        completed: HashSet<PathBuf>,
        completed_nonempty: usize,
        collision_renames: usize,
    }

    let run_extract = |pw: sevenz_rust::Password,
                       keep_partial_on_err: bool|
     -> std::result::Result<(Vec<PathBuf>, usize), Box<SevenZRunFailure>> {
        if is_cancelled(cancel) {
            return Err(Box::new(SevenZRunFailure {
                err: sevenz_rust::Error::other("cancelled"),
                cancelled: true,
                write_err: None,
                reader_fault: None,
                extracted: Vec::new(),
                completed: HashSet::new(),
                completed_nonempty: 0,
                collision_renames: 0,
            }));
        }
        let multi = match MultiVolumeReader::open(volumes) {
            Ok(r) => r,
            Err(e) => {
                let fault = VolumeReadFault::Io {
                    kind: e.kind(),
                    message: e.to_string(),
                };
                return Err(Box::new(SevenZRunFailure {
                    err: sevenz_rust::Error::io(e),
                    cancelled: false,
                    write_err: None,
                    reader_fault: Some(fault),
                    extracted: Vec::new(),
                    completed: HashSet::new(),
                    completed_nonempty: 0,
                    collision_renames: 0,
                }));
            }
        };
        let fault_handle = multi.fault_handle();
        let mut extracted = Vec::new();
        let mut completed = HashSet::new();
        let mut completed_nonempty = 0usize;
        let mut collision_renames = 0usize;
        let mut write_err: Option<std::io::Error> = None;
        let mut copy_buf = vec![0u8; COPY_CHUNK_BYTES];
        let res = sevenz_rust::decompress_with_extract_fn_and_password(
            BufReader::with_capacity(64 * 1024, CancellableReader::new(multi, cancel)),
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
                if entry.has_stream {
                    crate::storage::try_preallocate_file(&out_file, entry.size());
                }
                let was_renamed = target != desired_target;
                let mut out = Crc32Writer::new(
                    CancellableWriter::new(BufWriter::with_capacity(64 * 1024, out_file), cancel),
                    entry.has_crc,
                );
                let written =
                    match copy_cancellable_tracked(reader, &mut out, &mut copy_buf, cancel) {
                        Ok(n) => n,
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
                    };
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
                // `sevenz-rust 0.6.1`'s `Crc32VerifyingReader` only verifies CRC once `remaining <= 0`,
                // so a premature LZMA2 EOS (`0x00` control byte, ~1/256 on wrong-password AES garbage)
                // silently returns `Ok(0)` without verifying CRC. Enforce BOTH declared size and CRC32.
                let actual_crc = out.finalize_crc();
                let expected_size = entry.size();
                let size_mismatch = written != expected_size;
                let crc_mismatch = entry.has_crc && actual_crc.map(u64::from) != Some(entry.crc);
                if size_mismatch || crc_mismatch {
                    if !is_cancelled(cancel) && keep_partial_on_err && written > 0 {
                        drop(out);
                        if was_renamed {
                            collision_renames += 1;
                        }
                        extracted.push(target);
                    } else {
                        drop(out);
                        let _ = std::fs::remove_file(&target);
                    }
                    return if crc_mismatch && !size_mismatch {
                        Err(sevenz_rust::Error::ChecksumVerificationFailed)
                    } else {
                        Err(sevenz_rust::Error::other(format!(
                            "7z entry '{}' truncated/size mismatch: extracted {written} bytes, expected {expected_size}",
                            entry.name()
                        )))
                    };
                }
                if was_renamed {
                    collision_renames += 1;
                }
                if entry.has_stream && expected_size > 0 {
                    completed_nonempty += 1;
                }
                completed.insert(target.clone());
                extracted.push(target);
                Ok(true)
            },
        );
        match res {
            Ok(()) => Ok((extracted, collision_renames)),
            Err(err) => {
                let reader_fault = fault_handle
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take();
                Err(Box::new(SevenZRunFailure {
                    err,
                    cancelled: is_cancelled(cancel),
                    write_err,
                    reader_fault,
                    extracted,
                    completed,
                    completed_nonempty,
                    collision_renames,
                }))
            }
        }
    };

    // 1. Try without password first. `sevenz-rust` deterministically returns
    //    `Error::PasswordRequired` when an encrypted header or stream is encountered
    //    with an empty password, so we never confuse truncation/corruption with a password error.
    let first_fail = match run_extract(sevenz_rust::Password::empty(), options.keep_broken) {
        Ok((extracted, collision_renames)) => {
            return Ok(ExtractOutcome::Success(ExtractReport {
                format: ArchiveFormat::SevenZ,
                extracted_files: extracted,
                corrupt_files: Vec::new(),
                collision_renames,
                source_volumes: all_source_volumes.to_vec(),
                used_password_source: None,
                encrypted: false,
                direct_unpack_multiset: None,
                nested_par2_cache: None,
            }));
        }
        Err(fail) => fail,
    };

    if first_fail.cancelled || is_cancelled(cancel) {
        for p in first_fail.extracted {
            let _ = std::fs::remove_file(p);
        }
        return Err(NzbError::Cancelled);
    }
    if let Some(we) = first_fail.write_err {
        for p in first_fail.extracted {
            let _ = std::fs::remove_file(p);
        }
        return Err(map_write_io_error(we));
    }

    if let Some(VolumeReadFault::Io { .. }) = first_fail.reader_fault {
        for p in first_fail.extracted {
            let _ = std::fs::remove_file(p);
        }
        let fault = first_fail.reader_fault.unwrap();
        return Err(NzbError::Io(fault.to_io_error()));
    }

    let password_required = matches!(first_fail.err, sevenz_rust::Error::PasswordRequired);
    if !password_required {
        let reason = match first_fail.reader_fault {
            Some(VolumeReadFault::PrematureEof(msg)) => msg,
            _ => format_7z_error(&first_fail.err),
        };
        if options.keep_broken {
            let (kept, corrupt_files) =
                collect_kept_7z_files(&first_fail.extracted, &first_fail.completed);
            if !kept.is_empty() {
                return Ok(ExtractOutcome::PartialCorrupt {
                    report: ExtractReport {
                        format: ArchiveFormat::SevenZ,
                        extracted_files: kept,
                        corrupt_files,
                        collision_renames: first_fail.collision_renames,
                        source_volumes: all_source_volumes.to_vec(),
                        used_password_source: None,
                        encrypted: false,
                        direct_unpack_multiset: None,
                        nested_par2_cache: None,
                    },
                    reason,
                });
            }
        }
        for p in first_fail.extracted {
            let _ = std::fs::remove_file(p);
        }
        return Ok(ExtractOutcome::Corrupt(reason));
    }

    let unencrypted_nonempty = first_fail.completed_nonempty;
    // Confirmed password-protected archive: remove any unencrypted files extracted before
    // hitting the first encrypted stream so candidate-password retries start clean.
    for p in first_fail.extracted {
        let _ = std::fs::remove_file(p);
    }

    // 2. Try candidate passwords via AES256SHA256 decryption.
    let mut saw_password_failure = false;
    let mut non_password_corrupt: Option<String> = None;
    for cand in passwords {
        check_cancelled(cancel)?;
        match run_extract(
            sevenz_rust::Password::from(cand.value.as_str()),
            options.keep_broken,
        ) {
            Ok((extracted, collision_renames)) => {
                return Ok(ExtractOutcome::Success(ExtractReport {
                    format: ArchiveFormat::SevenZ,
                    extracted_files: extracted,
                    corrupt_files: Vec::new(),
                    collision_renames,
                    source_volumes: all_source_volumes.to_vec(),
                    used_password_source: Some(cand.source.clone()),
                    encrypted: true,
                    direct_unpack_multiset: None,
                    nested_par2_cache: None,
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
                    for p in fail.extracted {
                        let _ = std::fs::remove_file(p);
                    }
                    return Err(map_write_io_error(we));
                }

                let pw_confirmed = fail.completed_nonempty > unencrypted_nonempty;
                // Preserve real volume I/O or truncation faults even when `sevenz-rust` wraps
                // the underlying `io::Error` inside `Error::MaybeBadPassword`.
                match fail.reader_fault {
                    Some(f @ VolumeReadFault::Io { .. }) => {
                        for p in fail.extracted {
                            let _ = std::fs::remove_file(p);
                        }
                        return Err(NzbError::Io(f.to_io_error()));
                    }
                    Some(VolumeReadFault::PrematureEof(msg)) => {
                        if options.keep_broken && pw_confirmed {
                            let (kept, corrupt_files) =
                                collect_kept_7z_files(&fail.extracted, &fail.completed);
                            if !kept.is_empty() {
                                return Ok(ExtractOutcome::PartialCorrupt {
                                    report: ExtractReport {
                                        format: ArchiveFormat::SevenZ,
                                        extracted_files: kept,
                                        corrupt_files,
                                        collision_renames: fail.collision_renames,
                                        source_volumes: all_source_volumes.to_vec(),
                                        used_password_source: Some(cand.source.clone()),
                                        encrypted: true,
                                        direct_unpack_multiset: None,
                                        nested_par2_cache: None,
                                    },
                                    reason: msg,
                                });
                            }
                        }
                        for p in fail.extracted {
                            let _ = std::fs::remove_file(p);
                        }
                        return Ok(ExtractOutcome::Corrupt(msg));
                    }
                    None => {}
                }

                if pw_confirmed {
                    let reason = format_7z_error(&fail.err);
                    if options.keep_broken {
                        let (kept, corrupt_files) =
                            collect_kept_7z_files(&fail.extracted, &fail.completed);
                        if !kept.is_empty() {
                            return Ok(ExtractOutcome::PartialCorrupt {
                                report: ExtractReport {
                                    format: ArchiveFormat::SevenZ,
                                    extracted_files: kept,
                                    corrupt_files,
                                    collision_renames: fail.collision_renames,
                                    source_volumes: all_source_volumes.to_vec(),
                                    used_password_source: Some(cand.source.clone()),
                                    encrypted: true,
                                    direct_unpack_multiset: None,
                                    nested_par2_cache: None,
                                },
                                reason,
                            });
                        }
                    }
                    for p in fail.extracted {
                        let _ = std::fs::remove_file(p);
                    }
                    return Ok(ExtractOutcome::Corrupt(reason));
                }

                for p in fail.extracted {
                    let _ = std::fs::remove_file(p);
                }
                match fail.err {
                    sevenz_rust::Error::UnsupportedCompressionMethod(_)
                    | sevenz_rust::Error::Unsupported(_)
                    | sevenz_rust::Error::ExternalUnsupported
                    | sevenz_rust::Error::MaxMemLimited { .. } => {
                        non_password_corrupt = Some(format_7z_error(&fail.err));
                    }
                    _ => {
                        saw_password_failure = true;
                    }
                }
            }
        }
    }

    if !saw_password_failure {
        if let Some(reason) = non_password_corrupt {
            return Ok(ExtractOutcome::Corrupt(reason));
        }
    }

    Ok(ExtractOutcome::WrongPassword { encrypted: true })
}

#[cfg(any(test, feature = "test-support"))]
fn write_7z_u64(out: &mut Vec<u8>, mut value: u64) {
    let mut first = 0u64;
    let mut mask = 0x80u64;
    let mut i = 0u32;
    while i < 8 {
        if value < (1u64 << (7 * (i + 1))) {
            first |= value >> (8 * i);
            break;
        }
        first |= mask;
        mask >>= 1;
        i += 1;
    }
    out.push((first & 0xff) as u8);
    while i > 0 {
        out.push((value & 0xff) as u8);
        value >>= 8;
        i -= 1;
    }
}

/// Create a synthetic single-volume (`volume_size == 0`) or split multi-volume
/// (`<stem>.7z.001`, `.002`, ...) 7z archive with optional AES-256 encryption.
#[cfg(any(test, feature = "test-support"))]
pub fn create_7z_volumes(
    files: &[(&str, &[u8])],
    output_dir: &Path,
    stem: &str,
    volume_size: usize,
    password: Option<&str>,
    encrypt_header: bool,
) -> Result<Vec<PathBuf>> {
    std::fs::create_dir_all(output_dir)?;
    let mut cursor = std::io::Cursor::new(Vec::<u8>::new());
    {
        let mut writer = sevenz_rust::SevenZWriter::new(&mut cursor)
            .map_err(|e| NzbError::Archive(e.to_string()))?;
        if let Some(pw) = password {
            let methods = vec![
                sevenz_rust::AesEncoderOptions::new(pw.into()).into(),
                sevenz_rust::SevenZMethodConfiguration::new(sevenz_rust::SevenZMethod::LZMA2),
            ];
            writer.set_content_methods(methods);
            writer.set_encrypt_header(encrypt_header);
        }
        for (name, data) in files {
            let mut entry = sevenz_rust::SevenZArchiveEntry::default();
            entry.name = (*name).to_string();
            entry.is_directory = false;
            entry.has_stream = !data.is_empty();
            entry.size = data.len() as u64;
            let reader = if data.is_empty() { None } else { Some(*data) };
            writer
                .push_archive_entry(entry, reader)
                .map_err(|e| NzbError::Archive(e.to_string()))?;
        }
        writer
            .finish()
            .map_err(|e| NzbError::Archive(e.to_string()))?;
    }
    let mut raw = cursor.into_inner();
    if let Some(pw) = password.filter(|_| encrypt_header) {
        // `sevenz-rust 0.6.1`'s `write_encoded_header` silently falls back to an unencrypted
        // `K_HEADER` (0x01) whenever `compress_size + 20 >= raw_header.len()` (which happens
        // for small test fixtures). Re-wrap any unencrypted `K_HEADER` in a genuine
        // AES256SHA256 `K_ENCODED_HEADER` (0x17) so `encrypt_header: true` always encrypts.
        if raw.len() >= SIGNATURE_HEADER_SIZE as usize {
            let next_header_offset = u64::from_le_bytes(raw[12..20].try_into().unwrap());
            let next_header_size = u64::from_le_bytes(raw[20..28].try_into().unwrap());
            let hdr_start = (SIGNATURE_HEADER_SIZE + next_header_offset) as usize;
            let hdr_end = hdr_start.saturating_add(next_header_size as usize);
            if hdr_end <= raw.len() && raw.get(hdr_start) == Some(&0x01) {
                let raw_header = raw[hdr_start..hdr_end].to_vec();
                raw.truncate(hdr_start);

                let aes_opts = sevenz_rust::AesEncoderOptions::new(pw.into());
                let mut enc_bytes = Vec::with_capacity(raw_header.len() + 16);
                {
                    let cw = sevenz_rust::lzma::CountingWriter::new(&mut enc_bytes);
                    let mut enc = sevenz_rust::Aes256Sha256Encoder::new(cw, &aes_opts)
                        .map_err(|e| NzbError::Archive(e.to_string()))?;
                    enc.write_all(&raw_header)?;
                    let _ = enc.write(&[])?;
                }
                raw.extend_from_slice(&enc_bytes);

                let mut enc_header_desc = Vec::with_capacity(96);
                enc_header_desc.push(0x17); // K_ENCODED_HEADER
                                            // PackInfo
                enc_header_desc.push(0x06); // K_PACK_INFO
                write_7z_u64(&mut enc_header_desc, next_header_offset);
                write_7z_u64(&mut enc_header_desc, 1); // num_pack_streams = 1
                enc_header_desc.push(0x09); // K_SIZE
                write_7z_u64(&mut enc_header_desc, enc_bytes.len() as u64);
                enc_header_desc.push(0x0A); // K_CRC
                enc_header_desc.push(1); // all defined
                enc_header_desc.extend_from_slice(&crc32fast::hash(&enc_bytes).to_le_bytes());
                enc_header_desc.push(0x00); // K_END (PackInfo)
                                            // UnpackInfo
                enc_header_desc.push(0x07); // K_UNPACK_INFO
                enc_header_desc.push(0x0B); // K_FOLDER
                write_7z_u64(&mut enc_header_desc, 1); // num_folders = 1
                enc_header_desc.push(0); // external = 0
                write_7z_u64(&mut enc_header_desc, 1); // num_coders = 1
                let coder_id = sevenz_rust::SevenZMethod::ID_AES256SHA256;
                let props = aes_opts.properties();
                enc_header_desc.push((coder_id.len() as u8) | 0x20); // simple coder + has_attributes
                enc_header_desc.extend_from_slice(coder_id);
                write_7z_u64(&mut enc_header_desc, props.len() as u64);
                enc_header_desc.extend_from_slice(&props);
                enc_header_desc.push(0x0C); // K_CODERS_UNPACK_SIZE
                write_7z_u64(&mut enc_header_desc, raw_header.len() as u64);
                enc_header_desc.push(0x0A); // K_CRC
                enc_header_desc.push(1); // all defined
                enc_header_desc.extend_from_slice(&crc32fast::hash(&raw_header).to_le_bytes());
                enc_header_desc.push(0x00); // K_END (UnpackInfo)
                enc_header_desc.push(0x00); // K_END (StreamsInfo)

                let new_next_header_offset = (raw.len() as u64) - SIGNATURE_HEADER_SIZE;
                let new_next_header_size = enc_header_desc.len() as u64;
                let new_next_header_crc = crc32fast::hash(&enc_header_desc);
                raw.extend_from_slice(&enc_header_desc);

                raw[12..20].copy_from_slice(&new_next_header_offset.to_le_bytes());
                raw[20..28].copy_from_slice(&new_next_header_size.to_le_bytes());
                raw[28..32].copy_from_slice(&new_next_header_crc.to_le_bytes());
                let new_start_crc = crc32fast::hash(&raw[12..32]);
                raw[8..12].copy_from_slice(&new_start_crc.to_le_bytes());
            }
        }
        debug_assert!(
            matches!(
                sevenz_rust::Archive::read(&mut std::io::Cursor::new(&raw), raw.len() as u64, &[],),
                Err(sevenz_rust::Error::PasswordRequired)
            ),
            "create_7z_volumes(encrypt_header=true) must require a password to read header"
        );
        debug_assert!(
            sevenz_rust::Archive::read(
                &mut std::io::Cursor::new(&raw),
                raw.len() as u64,
                sevenz_rust::Password::from(pw).as_ref(),
            )
            .is_ok(),
            "create_7z_volumes(encrypt_header=true) must parse cleanly with the configured password"
        );
    }
    if volume_size == 0 {
        let out = output_dir.join(format!("{stem}.7z"));
        std::fs::write(&out, &raw)?;
        return Ok(vec![out]);
    }
    let mut vols = Vec::new();
    for (idx, chunk) in raw.chunks(volume_size).enumerate() {
        let out = output_dir.join(format!("{stem}.7z.{:03}", idx + 1));
        std::fs::write(&out, chunk)?;
        vols.push(out);
    }
    Ok(vols)
}
