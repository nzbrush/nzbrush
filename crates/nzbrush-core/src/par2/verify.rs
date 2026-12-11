use super::packets::{load_recovery_slices_from_files, Par2Set, Par2SliceChecksum};
use super::streaming::{
    compute_slice_checksum, compute_slice_crc32, crc_bitmap_contains, crc_bitmap_set,
    safe_par2_target_path, sequential_slice_group_len, verify_slice_group, Crc32Bitmap,
    RollingCrc32, StreamingPar2Verifier,
};
use super::verify_phase1::{verify_par2_set_phase1_inner, Phase1DamagedCache};
pub use super::verify_phase1::{Par2FileVerifyStatus, Par2SliceLocation, Par2VerifyReport};
use crate::error::{NzbError, Result};
use md5::{Digest, Md5};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

pub fn update_report_recovery_slices(set: &Par2Set, report: &mut Par2VerifyReport) {
    report.available_recovery_slices = set.recovery_slices.len();
    let has_unsafe = report.files.iter().any(|f| f.unsafe_path);
    report.repairable = !has_unsafe
        && (!report.needs_repair
            || report.available_recovery_slices >= report.missing_or_damaged_slices);
}

/// Returns true if `filename`'s extension matches any entry in `ignore_exts`
/// (case-insensitive, ignoring optional leading `.` and surrounding whitespace).
pub fn is_quick_check_ignored_file(filename: &str, ignore_exts: &[String]) -> bool {
    if ignore_exts.is_empty() {
        return false;
    }
    let Some(ext) = Path::new(filename).extension().and_then(|e| e.to_str()) else {
        return false;
    };
    let ext = ext.trim();
    if ext.is_empty() {
        return false;
    }
    ignore_exts.iter().any(|pat| {
        let p = pat.trim().trim_start_matches('.');
        !p.is_empty() && ext.eq_ignore_ascii_case(p)
    })
}

/// Outcome of applying `quick_check_ext_ignore` to a [`Par2VerifyReport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuickCheckIgnoreResult {
    /// Ignored companion filenames that were missing or damaged and skipped because every
    /// non-ignored file in the PAR2 set verified intact.
    pub skipped_files: Vec<String>,
    /// True if one or more intact non-ignored files still require pure rename / byte-realignment
    /// reconstruction (`needs_reconstruction == true`, 0 recovery blocks needed).
    pub non_ignored_needs_reconstruction: bool,
}

/// Apply SABnzbd-compatible `quick_check_ext_ignore` filtering to `report`.
///
/// When a PAR2 set has no unsafe paths, contains at least one non-ignored file, every non-ignored
/// file has all slices verified intact, and only companion files matching `ignore_exts` are
/// missing or damaged, those ignored files are marked `ignored = true` and excluded from
/// `missing_or_damaged_slices`. If no intact non-ignored file needs renaming/realignment,
/// `report.needs_repair` becomes `false` so callers can skip fetching PAR2 recovery volumes and
/// proceed directly to extraction.
pub fn apply_quick_check_ext_ignore(
    report: &mut Par2VerifyReport,
    ignore_exts: &[String],
) -> Option<QuickCheckIgnoreResult> {
    if !report.needs_repair || ignore_exts.is_empty() {
        return None;
    }
    if report.files.iter().any(|f| f.unsafe_path) {
        return None;
    }

    let mut non_ignored_count = 0usize;
    let mut skipped_indices = Vec::new();
    for (idx, f) in report.files.iter().enumerate() {
        if is_quick_check_ignored_file(&f.filename, ignore_exts) {
            let missing_or_damaged =
                !f.damaged_slices.is_empty() || (!f.present && f.matched_source_path.is_none());
            if missing_or_damaged {
                skipped_indices.push(idx);
            }
        } else {
            non_ignored_count += 1;
            let intact = if f.total_slices == 0 {
                f.present || f.matched_source_path.is_some()
            } else {
                f.damaged_slices.is_empty() && f.valid_slices == f.total_slices
            };
            if !intact {
                return None;
            }
        }
    }

    if non_ignored_count == 0 || skipped_indices.is_empty() {
        return None;
    }

    let mut skipped_files = Vec::with_capacity(skipped_indices.len());
    for idx in skipped_indices {
        let f = &mut report.files[idx];
        f.ignored = true;
        skipped_files.push(f.filename.clone());
    }

    report.missing_or_damaged_slices = 0;
    let non_ignored_needs_reconstruction = report
        .files
        .iter()
        .any(|f| !f.ignored && f.needs_reconstruction);
    report.needs_repair = non_ignored_needs_reconstruction;
    report.repairable = true;

    Some(QuickCheckIgnoreResult {
        skipped_files,
        non_ignored_needs_reconstruction,
    })
}

pub fn refresh_recovery_slices(
    set: &mut Par2Set,
    report: &mut Par2VerifyReport,
    work_dir: &Path,
) -> Result<usize> {
    let mut par2_paths = Vec::new();
    if let Ok(entries) = std::fs::read_dir(work_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() {
                let is_par2 = path
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|e| e.eq_ignore_ascii_case("par2"))
                    .unwrap_or(false);
                if is_par2 {
                    par2_paths.push(path);
                }
            }
        }
    }
    par2_paths.sort();
    let added = load_recovery_slices_from_files(set, &par2_paths)?;
    update_report_recovery_slices(set, report);
    Ok(added)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Par2RepairReport {
    pub set_id: String,
    pub repaired_slices: usize,
    pub repaired_files: Vec<String>,
    pub in_place: bool,
    pub verified_after_repair: bool,
    /// Total bytes read from disk during repair (and any fallback post-repair verification).
    #[serde(default)]
    pub disk_read_bytes: u64,
    /// Exact `(old_source_path, new_target_path)` pairs moved via zero-copy atomic rename
    /// without modifying file contents.
    #[serde(default)]
    pub zero_copy_renames: Vec<(PathBuf, PathBuf)>,
    /// Exact misnamed/extra source files intentionally deleted after their slices were copied or
    /// reconstructed into canonical target files.
    #[serde(default)]
    pub removed_extra_sources: Vec<PathBuf>,
    /// `true` iff this repair performed zero slice repairs, zero byte-copy/shift reconstructions,
    /// zero extra-file deletions, and overwrote zero distinct pre-existing target files (i.e. only
    /// pure zero-copy atomic renames, if any, were executed).
    #[serde(default)]
    pub all_zero_copy_renames: bool,
    /// Number of Reed-Solomon stripe passes executed (`0` when no RS repair ran).
    #[serde(default)]
    pub stripes: usize,
    /// Stripe buffer size in bytes used for RS repair (`0` when no RS repair ran).
    #[serde(default)]
    pub stripe_size: usize,
    /// Wall-clock milliseconds spent reading source and recovery data from disk.
    #[serde(default)]
    pub read_ms: u64,
    /// Wall-clock milliseconds spent in non-overlapped GF(2^16) compute and in-memory hashing.
    #[serde(default)]
    pub gf_ms: u64,
    /// Wall-clock milliseconds spent writing repaired/reconstructed bytes to disk.
    #[serde(default)]
    pub write_ms: u64,
    /// Wall-clock milliseconds spent in `set_len`/`sync_data` and fallback post-repair MD5 verification.
    #[serde(default)]
    pub sync_ms: u64,
}

/// Verify a file's length and full MD5 using a bounded streaming 256 KiB buffer (never loads whole file).
pub fn verify_file_md5_streaming(
    path: &Path,
    expected_len: u64,
    expected_md5: &[u8; 16],
) -> Result<(bool, u64)> {
    let mut file = File::open(path)?;
    let actual_len = file.metadata()?.len();
    if actual_len != expected_len {
        return Ok((false, 0));
    }
    let mut hasher = Md5::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut read_bytes = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        read_bytes += n as u64;
    }
    let actual_md5: [u8; 16] = hasher.finalize().into();
    Ok((
        actual_md5 == *expected_md5 && read_bytes == expected_len,
        read_bytes,
    ))
}

/// Verify all recovery files in a PAR2 set, reusing per-slice streaming verification results
/// even for partially damaged files.
/// Defaults to CRC32-first quick verification for intact expected-size files; see
/// [`verify_par2_set_with_mode`] to force full MD5+CRC32 verification.
pub fn verify_par2_set(
    set: &Par2Set,
    work_dir: &Path,
    streaming: Option<&StreamingPar2Verifier>,
) -> Result<Par2VerifyReport> {
    verify_par2_set_with_mode(set, work_dir, streaming, false)
}

/// Verify all recovery files in a PAR2 set with explicit full-MD5 mode control.
///
/// When `full_md5_verify` is `false`, intact slices at the expected offset of an expected-size
/// file are verified via CRC32 first (skipping MD5 on match). Unexpected-size files and files
/// with detected damage always verify full MD5+CRC32 on unread slices.
pub fn verify_par2_set_with_mode(
    set: &Par2Set,
    work_dir: &Path,
    streaming: Option<&StreamingPar2Verifier>,
    full_md5_verify: bool,
) -> Result<Par2VerifyReport> {
    verify_par2_set_cancellable(set, work_dir, streaming, full_md5_verify, None)
}

/// Compute MD5 of the first `min(file_len, 16384)` bytes of `path`, returning `(hash_16k, file_len, bytes_read)`.
fn compute_file_hash_16k(path: &Path) -> Result<([u8; 16], u64, u64)> {
    let mut f = File::open(path)?;
    let file_len = f.metadata()?.len();
    let want = (file_len as usize).min(16_384);
    let mut buf = [0u8; 16_384];
    if want > 0 {
        f.read_exact(&mut buf[..want])?;
    }
    let hash: [u8; 16] = Md5::digest(&buf[..want]).into();
    Ok((hash, file_len, want as u64))
}

/// Enumerate non-canonical candidate source files inside `work_dir` (including safe subdirectories)
/// for renamed/obfuscated file recovery, excluding canonical files of the current set and any
/// paths present in `exclude_extra_files`.
fn enumerate_extra_files(
    work_dir: &Path,
    canonical_paths: &HashSet<PathBuf>,
    exclude_extra_files: &HashSet<PathBuf>,
) -> Vec<(PathBuf, u64)> {
    let mut excluded_rel: HashSet<PathBuf> = HashSet::new();
    let canon_work_dir = if exclude_extra_files.is_empty() && canonical_paths.is_empty() {
        None
    } else {
        std::fs::canonicalize(work_dir).ok()
    };

    let mut insert_rel = |p: &Path| {
        if let Ok(rel) = p.strip_prefix(work_dir) {
            excluded_rel.insert(rel.to_path_buf());
            return;
        }
        if let Some(cw) = canon_work_dir.as_ref() {
            if let Ok(rel) = p.strip_prefix(cw) {
                excluded_rel.insert(rel.to_path_buf());
                return;
            }
        }
        if p.is_relative() {
            excluded_rel.insert(p.to_path_buf());
        } else if let Some(cw) = canon_work_dir.as_ref() {
            if let Ok(cp) = std::fs::canonicalize(p) {
                if let Ok(rel) = cp.strip_prefix(cw) {
                    excluded_rel.insert(rel.to_path_buf());
                }
            }
        }
    };

    for p in canonical_paths {
        insert_rel(p);
    }
    for p in exclude_extra_files {
        insert_rel(p);
    }

    let mut extra = Vec::new();
    let mut stack = vec![work_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            let os_name = entry.file_name();
            let name = os_name.to_string_lossy();
            if name.starts_with('.')
                || name.starts_with("_UNPACK_")
                || name.starts_with("_PUBLISH_")
            {
                continue;
            }
            let path = entry.path();
            if ft.is_dir() {
                stack.push(path);
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            if canonical_paths.contains(&path) || exclude_extra_files.contains(&path) {
                continue;
            }
            if let Ok(rel) = path.strip_prefix(work_dir) {
                if excluded_rel.contains(rel) {
                    continue;
                }
            }
            if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
                if ext.eq_ignore_ascii_case("par2") || ext.eq_ignore_ascii_case("rev") {
                    continue;
                }
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            extra.push((path, meta.len()));
        }
    }
    extra.sort_by(|a, b| a.0.cmp(&b.0));
    extra
}

struct TailSliceTarget {
    file_idx: usize,
    local_idx: usize,
    byte_len: usize,
    expected: Par2SliceChecksum,
}

pub(super) struct SlidingScanHit {
    file_idx: usize,
    local_idx: usize,
    source_path: PathBuf,
    byte_offset: u64,
    byte_len: usize,
}

pub(super) type FullSliceCrcMap = HashMap<u32, Vec<(usize, usize, [u8; 16])>>;

struct DamagedByteInterval {
    start: u64,
    end: u64,
    slice_run: Option<(usize, usize)>,
}

pub(super) struct SlidingScanContext<'a> {
    pub(super) slice_size: usize,
    pub(super) crc_bitmap: &'a Crc32Bitmap,
    pub(super) full_crc_map: &'a FullSliceCrcMap,
    pub(super) still_damaged: &'a mut std::collections::HashSet<(usize, usize)>,
    pub(super) hits: &'a mut Vec<SlidingScanHit>,
    pub(super) cancel: Option<&'a AtomicBool>,
}

/// Slide `RollingCrc32` across an in-memory buffer `data` starting at file offset `base_offset`.
fn scan_buffer_sliding_window(
    data: &[u8],
    base_offset: u64,
    source_path: &Path,
    roller: &mut RollingCrc32,
    ctx: &mut SlidingScanContext<'_>,
    last_match_end: &mut Option<u64>,
) -> Result<()> {
    let w = ctx.slice_size;
    if data.len() < w || ctx.still_damaged.is_empty() || ctx.full_crc_map.is_empty() {
        return Ok(());
    }
    let mut cursor = 0usize;
    let mut seeded = false;
    let mut bytes_since_cancel = 0usize;

    while cursor + w <= data.len() {
        if bytes_since_cancel >= 256 * 1024 {
            bytes_since_cancel = 0;
            if ctx.cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                return Err(NzbError::Cancelled);
            }
        }
        if !seeded {
            roller.reset(&data[cursor..cursor + w]);
            seeded = true;
            bytes_since_cancel += w;
        }

        let max_steps = (data.len() - w - cursor)
            .min((256 * 1024usize).saturating_sub(bytes_since_cancel).max(1));
        if max_steps > 0 {
            let outs = &data[cursor..cursor + max_steps];
            let ins = &data[cursor + w..cursor + w + max_steps];
            let mut step = 0usize;
            while step < max_steps {
                if crc_bitmap_contains(ctx.crc_bitmap, roller.value()) {
                    break;
                }
                roller.roll(outs[step], ins[step]);
                step += 1;
            }
            cursor += step;
            bytes_since_cancel += step;
        }

        let crc = roller.value();
        if crc_bitmap_contains(ctx.crc_bitmap, crc) {
            if let Some(cands) = ctx.full_crc_map.get(&crc) {
                if cands
                    .iter()
                    .any(|&(fi, si, _)| ctx.still_damaged.contains(&(fi, si)))
                {
                    let md5: [u8; 16] = Md5::digest(&data[cursor..cursor + w]).into();
                    let mut matched_any = false;
                    let file_off = base_offset + cursor as u64;
                    for &(fi, si, expected_md5) in cands {
                        if expected_md5 == md5 && ctx.still_damaged.remove(&(fi, si)) {
                            ctx.hits.push(SlidingScanHit {
                                file_idx: fi,
                                local_idx: si,
                                source_path: source_path.to_path_buf(),
                                byte_offset: file_off,
                                byte_len: w,
                            });
                            matched_any = true;
                        }
                    }
                    if matched_any {
                        *last_match_end = Some(file_off + w as u64);
                        if ctx.still_damaged.is_empty() {
                            return Ok(());
                        }
                        cursor += w;
                        seeded = false;
                        continue;
                    }
                }
            }
        }
        if cursor + w < data.len() {
            roller.roll(data[cursor], data[cursor + w]);
            cursor += 1;
            bytes_since_cancel += 1;
        } else {
            break;
        }
    }
    Ok(())
}

/// Stream `[range_start..range_end)` of `path` using a bounded carryover buffer and `RollingCrc32`.
#[allow(clippy::too_many_arguments)]
pub(super) fn scan_file_range_sliding_window(
    path: &Path,
    range_start: u64,
    range_end: u64,
    buf: &mut Vec<u8>,
    roller: &mut RollingCrc32,
    ctx: &mut SlidingScanContext<'_>,
    disk_reread_bytes: &mut u64,
    last_match_end: &mut Option<u64>,
) -> Result<()> {
    if ctx.cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        return Err(NzbError::Cancelled);
    }
    let w = ctx.slice_size;
    let range_len = range_end.saturating_sub(range_start);
    if range_len < w as u64 || ctx.still_damaged.is_empty() || ctx.full_crc_map.is_empty() {
        return Ok(());
    }

    // Always allocate bounded refill headroom beyond a single slice window `w`,
    // otherwise `w >= 8 MiB` collapses `buf_cap == w` and degenerates into
    // 1-byte refills with O(N * w) memmoves and full CRC32 re-hashing.
    let headroom = w.clamp(256 * 1024, 4 * 1024 * 1024);
    let target_cap = w
        .saturating_mul(4)
        .clamp(256 * 1024, 8 * 1024 * 1024)
        .max(w.saturating_add(headroom));
    let buf_cap = target_cap.min(range_len.min(usize::MAX as u64) as usize);
    if buf.len() < buf_cap {
        buf.resize(buf_cap, 0);
    }

    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start(range_start))?;

    let mut buf_file_off = range_start;
    let mut next_read_off = range_start;
    let mut valid_len = 0usize;
    let mut cursor = 0usize;
    let mut seeded = false;
    let mut need_refill_roll = false;
    let mut bytes_since_cancel = 0usize;

    loop {
        if ctx.still_damaged.is_empty() {
            break;
        }
        if need_refill_roll || cursor + w > valid_len {
            if next_read_off >= range_end {
                break;
            }
            if need_refill_roll {
                // Keep the trailing `w` bytes and preserve `roller`'s state so we can roll
                // straight across the refill boundary without recomputing an O(w) CRC32 reset.
                debug_assert!(seeded && cursor + w == valid_len);
                buf.copy_within(cursor..valid_len, 0);
                buf_file_off += cursor as u64;
                valid_len = w;
                cursor = 0;
            } else if cursor < valid_len {
                let carry = valid_len - cursor;
                buf.copy_within(cursor..valid_len, 0);
                buf_file_off += cursor as u64;
                valid_len = carry;
                cursor = 0;
                seeded = false;
            } else {
                buf_file_off = next_read_off;
                valid_len = 0;
                cursor = 0;
                seeded = false;
            }

            while valid_len < buf_cap && next_read_off < range_end {
                if ctx.cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                    return Err(NzbError::Cancelled);
                }
                let rem = (range_end - next_read_off).min(256 * 1024) as usize;
                let want = (buf_cap - valid_len).min(rem);
                let n = file.read(&mut buf[valid_len..valid_len + want])?;
                if n == 0 {
                    next_read_off = range_end;
                    break;
                }
                valid_len += n;
                next_read_off += n as u64;
                *disk_reread_bytes += n as u64;
            }

            if need_refill_roll {
                need_refill_roll = false;
                if valid_len <= w {
                    break;
                }
                roller.roll(buf[0], buf[w]);
                cursor = 1;
                bytes_since_cancel += 1;
            } else if cursor + w > valid_len {
                break;
            }
        }

        while cursor + w <= valid_len {
            if bytes_since_cancel >= 256 * 1024 {
                bytes_since_cancel = 0;
                if ctx.cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                    return Err(NzbError::Cancelled);
                }
            }
            if !seeded {
                roller.reset(&buf[cursor..cursor + w]);
                seeded = true;
                bytes_since_cancel += w;
            }

            let max_steps = (valid_len - w - cursor)
                .min((256 * 1024usize).saturating_sub(bytes_since_cancel).max(1));
            if max_steps > 0 {
                let outs = &buf[cursor..cursor + max_steps];
                let ins = &buf[cursor + w..cursor + w + max_steps];
                let mut step = 0usize;
                while step < max_steps {
                    if crc_bitmap_contains(ctx.crc_bitmap, roller.value()) {
                        break;
                    }
                    roller.roll(outs[step], ins[step]);
                    step += 1;
                }
                cursor += step;
                bytes_since_cancel += step;
            }

            let crc = roller.value();
            if crc_bitmap_contains(ctx.crc_bitmap, crc) {
                if let Some(cands) = ctx.full_crc_map.get(&crc) {
                    if cands
                        .iter()
                        .any(|&(fi, si, _)| ctx.still_damaged.contains(&(fi, si)))
                    {
                        let md5: [u8; 16] = Md5::digest(&buf[cursor..cursor + w]).into();
                        let mut matched_any = false;
                        let file_off = buf_file_off + cursor as u64;
                        for &(fi, si, expected_md5) in cands {
                            if expected_md5 == md5 && ctx.still_damaged.remove(&(fi, si)) {
                                ctx.hits.push(SlidingScanHit {
                                    file_idx: fi,
                                    local_idx: si,
                                    source_path: path.to_path_buf(),
                                    byte_offset: file_off,
                                    byte_len: w,
                                });
                                matched_any = true;
                            }
                        }
                        if matched_any {
                            *last_match_end = Some(file_off + w as u64);
                            if ctx.still_damaged.is_empty() {
                                return Ok(());
                            }
                            cursor += w;
                            seeded = false;
                            continue;
                        }
                    }
                }
            }
            if cursor + w < valid_len {
                roller.roll(buf[cursor], buf[cursor + w]);
                cursor += 1;
                bytes_since_cancel += 1;
            } else {
                // Keep the trailing `w` bytes so windows spanning the refill boundary roll in O(1).
                need_refill_roll = true;
                break;
            }
        }
    }

    Ok(())
}

/// Check remaining partial tail slice targets at `file_len - tail_len` and `last_match_end`.
#[allow(clippy::too_many_arguments)]
fn check_tail_targets_in_file(
    path: &Path,
    file_len: u64,
    canonical_file_idx: Option<usize>,
    slice_size: usize,
    tail_targets: &[TailSliceTarget],
    last_match_end: Option<u64>,
    still_damaged: &mut std::collections::HashSet<(usize, usize)>,
    hits: &mut Vec<SlidingScanHit>,
    disk_reread_bytes: &mut u64,
    cancel: Option<&AtomicBool>,
) -> Result<()> {
    if tail_targets.is_empty() || still_damaged.is_empty() || file_len == 0 {
        return Ok(());
    }
    let mut file: Option<File> = None;
    let mut tail_buf: Vec<u8> = Vec::new();
    let mut computed_cache: HashMap<(u64, usize), Par2SliceChecksum> = HashMap::new();

    for target in tail_targets {
        if !still_damaged.contains(&(target.file_idx, target.local_idx)) {
            continue;
        }
        let tail_len = target.byte_len;
        if tail_len == 0 || (tail_len as u64) > file_len {
            continue;
        }

        let mut offsets = [None; 2];
        let mut n_off = 0usize;
        let end_off = file_len.saturating_sub(tail_len as u64);
        offsets[n_off] = Some(end_off);
        n_off += 1;
        if let Some(m_end) = last_match_end {
            if m_end != end_off && m_end.saturating_add(tail_len as u64) <= file_len {
                offsets[n_off] = Some(m_end);
                n_off += 1;
            }
        }

        for off in offsets.into_iter().take(n_off).flatten() {
            if canonical_file_idx == Some(target.file_idx)
                && off == (target.local_idx as u64) * (slice_size as u64)
            {
                // Phase 1 already checked this exact canonical offset for this file.
                continue;
            }
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                return Err(NzbError::Cancelled);
            }
            let csum = if let Some(&cached) = computed_cache.get(&(off, tail_len)) {
                cached
            } else {
                let f = match file.as_mut() {
                    Some(f) => f,
                    None => {
                        file = Some(File::open(path)?);
                        file.as_mut().unwrap()
                    }
                };
                if tail_buf.len() < tail_len {
                    tail_buf.resize(tail_len, 0);
                }
                f.seek(SeekFrom::Start(off))?;
                f.read_exact(&mut tail_buf[..tail_len])?;
                *disk_reread_bytes += tail_len as u64;
                let c = compute_slice_checksum(&tail_buf[..tail_len], slice_size);
                computed_cache.insert((off, tail_len), c);
                c
            };
            if csum == target.expected && still_damaged.remove(&(target.file_idx, target.local_idx))
            {
                hits.push(SlidingScanHit {
                    file_idx: target.file_idx,
                    local_idx: target.local_idx,
                    source_path: path.to_path_buf(),
                    byte_offset: off,
                    byte_len: tail_len,
                });
                break;
            }
        }
    }
    Ok(())
}

/// Return the canonical on-disk paths of files in `vrep` that exist on disk and matched at least
/// one valid slice during verification (used to exclude files owned by other PAR2 sets during
/// Phase 2 extra-file scanning).
pub fn par2_report_owned_paths(work_dir: &Path, vrep: &Par2VerifyReport) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for st in &vrep.files {
        if st.unsafe_path || !st.present || st.valid_slices == 0 {
            continue;
        }
        if let Ok(path) = safe_par2_target_path(work_dir, &st.filename) {
            if path.is_file() {
                out.push(path);
            }
        }
    }
    out
}

/// Phase 2 verification: cross-file rename discovery (`hash_16k`) + O(1) Rolling CRC32
/// sliding-window scan, skipping any extra files listed in `exclude_extra_files`.
fn verify_par2_set_phase2_inner(
    set: &Par2Set,
    work_dir: &Path,
    vrep: &mut Par2VerifyReport,
    streaming: Option<&StreamingPar2Verifier>,
    exclude_extra_files: &HashSet<PathBuf>,
    phase1_damaged_cache: &Phase1DamagedCache,
    cancel: Option<&AtomicBool>,
) -> Result<()> {
    if set.slice_size == 0 {
        return Err(NzbError::Par2(
            "PAR2 set missing Main packet / slice_size".into(),
        ));
    }
    let slice_size = set.slice_size as usize;

    // Fast path: nothing missing/damaged on any safe file -> zero extra directory scans or reads!
    let has_safe_damage = vrep
        .files
        .iter()
        .any(|st| !st.unsafe_path && !st.damaged_slices.is_empty());
    if vrep.missing_or_damaged_slices == 0 || !has_safe_damage {
        return Ok(());
    }

    let full_md5_verify = vrep.full_md5_verified;
    let valid_fids: Vec<[u8; 16]> = set
        .recovery_file_ids
        .iter()
        .copied()
        .filter(|fid| set.files.contains_key(fid))
        .collect();
    let mut file_meta: Vec<(Option<[u8; 16]>, Option<PathBuf>, u64)> =
        Vec::with_capacity(vrep.files.len());
    for (idx, st) in vrep.files.iter().enumerate() {
        let fid = valid_fids
            .get(idx)
            .copied()
            .filter(|f| set.files.get(f).is_some_and(|d| d.filename == st.filename))
            .or_else(|| {
                valid_fids
                    .iter()
                    .copied()
                    .find(|f| set.files.get(f).is_some_and(|d| d.filename == st.filename))
            });
        let canonical_path = if st.unsafe_path {
            None
        } else {
            safe_par2_target_path(work_dir, &st.filename).ok()
        };
        let on_disk_len = if st.present {
            canonical_path
                .as_ref()
                .and_then(|p| std::fs::metadata(p).ok())
                .map(|m| m.len())
                .unwrap_or(0)
        } else {
            0
        };
        file_meta.push((fid, canonical_path, on_disk_len));
    }

    let canonical_paths: HashSet<PathBuf> = set
        .recovery_file_ids
        .iter()
        .filter_map(|fid| set.files.get(fid))
        .filter_map(|d| safe_par2_target_path(work_dir, &d.filename).ok())
        .collect();
    let extra_files = enumerate_extra_files(work_dir, &canonical_paths, exclude_extra_files);
    let mut claimed_extra = vec![false; extra_files.len()];
    let mut extra_last_match_end: Vec<Option<u64>> = vec![None; extra_files.len()];

    // Step 2a: Fast `hash_16k` rename match for missing safe canonical target files.
    let has_missing_safe_file = vrep
        .files
        .iter()
        .any(|st| !st.present && !st.unsafe_path && !st.damaged_slices.is_empty());
    if has_missing_safe_file && !extra_files.is_empty() {
        let mut extra_hashes: Vec<Option<[u8; 16]>> = vec![None; extra_files.len()];
        let mut scratch_buf: Vec<u8> = Vec::new();
        let mut zero_slice_csum: Option<Par2SliceChecksum> = None;

        for (e_idx, (epath, _)) in extra_files.iter().enumerate() {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                return Err(NzbError::Cancelled);
            }
            if let Ok((h16k, _, read_b)) = compute_file_hash_16k(epath) {
                vrep.disk_reread_bytes += read_b;
                extra_hashes[e_idx] = Some(h16k);
            }
        }

        for f_idx in 0..vrep.files.len() {
            if vrep.files[f_idx].present
                || vrep.files[f_idx].unsafe_path
                || vrep.files[f_idx].damaged_slices.is_empty()
            {
                continue;
            }
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                return Err(NzbError::Cancelled);
            }
            let Some(fid) = file_meta[f_idx].0 else {
                continue;
            };
            let Some(desc) = set.files.get(&fid) else {
                continue;
            };
            let num_slices = vrep.files[f_idx].total_slices;

            // Collect all unclaimed extra files matching `hash_16k`, ordered with exact-length
            // candidates first so genuine obfuscated copies are inspected before unrelated
            // zero-prefixed donors of other lengths.
            let mut candidate_indices: Vec<usize> = extra_files
                .iter()
                .enumerate()
                .filter(|&(i, &(_, elen))| {
                    !claimed_extra[i]
                        && extra_hashes[i] == Some(desc.hash_16k)
                        && elen == desc.length
                })
                .map(|(i, _)| i)
                .collect();
            candidate_indices.extend(
                extra_files
                    .iter()
                    .enumerate()
                    .filter(|&(i, &(_, elen))| {
                        !claimed_extra[i]
                            && extra_hashes[i] == Some(desc.hash_16k)
                            && elen != desc.length
                    })
                    .map(|(i, _)| i),
            );
            if candidate_indices.is_empty() {
                continue;
            }

            let target_is_all_zero = set.checksums.get(&fid).is_some_and(|csums| {
                if num_slices == 0 || csums.len() < num_slices {
                    return false;
                }
                let z_csum =
                    *zero_slice_csum.get_or_insert_with(|| compute_slice_checksum(&[], slice_size));
                csums.iter().take(num_slices).all(|c| *c == z_csum)
            });

            for e_idx in candidate_indices {
                if vrep.files[f_idx].matched_source_path.is_some() {
                    break;
                }
                let (ref extra_path, extra_len) = extra_files[e_idx];
                if vrep.files[f_idx].damaged_slices.is_empty()
                    && (!target_is_all_zero || extra_len != desc.length)
                {
                    break;
                }
                if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                    return Err(NzbError::Cancelled);
                }

                if let Some(csums) = set.checksums.get(&fid) {
                    let mut matched_slices: Vec<(usize, u64, usize)> =
                        Vec::with_capacity(num_slices);
                    let mut verified_all_from_streaming = false;

                    if extra_len == desc.length {
                        let mut used_streaming_fast_path = false;
                        if !full_md5_verify
                            && !target_is_all_zero
                            && num_slices > 0
                            && csums.len() >= num_slices
                        {
                            let extra_rel_name = extra_path
                                .strip_prefix(work_dir)
                                .ok()
                                .map(|p| p.to_string_lossy().replace('\\', "/"));
                            let cached_map = streaming.and_then(|sv| {
                                extra_rel_name.as_deref().and_then(|name| {
                                    if !sv.disk_signature_matches(name, extra_path) {
                                        return None;
                                    }
                                    sv.get_cached_slice_status_for_verified_alias(
                                        name,
                                        &fid,
                                        desc.length,
                                        set.slice_size,
                                        desc.hash_16k,
                                        csums,
                                    )
                                })
                            });
                            if let Some(cached) = cached_map {
                                let has_any_hit =
                                    (0..num_slices).any(|sidx| cached.get(&sidx) == Some(&true));
                                let has_no_fail =
                                    (0..num_slices).all(|sidx| cached.get(&sidx) != Some(&false));
                                if has_any_hit && has_no_fail {
                                    let mut ef_opt: Option<File> = None;
                                    let mut ef_pos: u64 = 0;
                                    let mut body_reread_bytes: u64 = 0;
                                    let mut fast_all_ok = true;

                                    for (sidx, expected_csum) in
                                        csums.iter().enumerate().take(num_slices)
                                    {
                                        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                                            return Err(NzbError::Cancelled);
                                        }
                                        let offset = (sidx as u64) * set.slice_size;
                                        let want_len =
                                            ((desc.length - offset).min(set.slice_size)) as usize;
                                        if cached.get(&sidx) == Some(&true) {
                                            matched_slices.push((sidx, offset, want_len));
                                            continue;
                                        }
                                        if ef_opt.is_none() {
                                            match File::open(extra_path) {
                                                Ok(f) => ef_opt = Some(f),
                                                Err(_) => {
                                                    fast_all_ok = false;
                                                    break;
                                                }
                                            }
                                        }
                                        let ef = ef_opt.as_mut().expect("opened above");
                                        if ef_pos != offset
                                            && ef.seek(SeekFrom::Start(offset)).is_err()
                                        {
                                            fast_all_ok = false;
                                            break;
                                        }
                                        if scratch_buf.len() < want_len {
                                            scratch_buf.resize(want_len, 0);
                                        }
                                        if ef.read_exact(&mut scratch_buf[..want_len]).is_err() {
                                            fast_all_ok = false;
                                            break;
                                        }
                                        ef_pos = offset + want_len as u64;
                                        vrep.disk_reread_bytes += want_len as u64;
                                        body_reread_bytes += want_len as u64;
                                        if compute_slice_crc32(&scratch_buf[..want_len], slice_size)
                                            != expected_csum.crc32
                                        {
                                            fast_all_ok = false;
                                            break;
                                        }
                                        matched_slices.push((sidx, offset, want_len));
                                    }

                                    if fast_all_ok && matched_slices.len() == num_slices {
                                        used_streaming_fast_path = true;
                                        verified_all_from_streaming = body_reread_bytes == 0
                                            && vrep.files[f_idx].damaged_slices.len() == num_slices;
                                    } else {
                                        matched_slices.clear();
                                    }
                                }
                            }
                        }

                        if !used_streaming_fast_path {
                            let Ok(mut ef) = File::open(extra_path) else {
                                continue;
                            };
                            // Single sequential read pass verifying all slices (and full MD5 when enabled).
                            let mut all_slices_ok = csums.len() >= num_slices;
                            let mut full_hasher = if full_md5_verify {
                                Some(Md5::new())
                            } else {
                                None
                            };
                            let mut read_aborted = false;
                            let mut next_slice = 0usize;

                            while next_slice < num_slices {
                                let sidx = next_slice;
                                next_slice += 1;
                                if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                                    return Err(NzbError::Cancelled);
                                }
                                let offset = (sidx as u64) * set.slice_size;
                                let want_len =
                                    ((desc.length - offset).min(set.slice_size)) as usize;

                                let g = if full_md5_verify {
                                    ((desc.length - offset) / set.slice_size)
                                        .min(sequential_slice_group_len(slice_size) as u64)
                                        .min(csums.len().saturating_sub(sidx) as u64)
                                        as usize
                                } else {
                                    0
                                };
                                if g >= 4 {
                                    let n = g * slice_size;
                                    if scratch_buf.len() < n {
                                        scratch_buf.resize(n, 0);
                                    }
                                    if ef.read_exact(&mut scratch_buf[..n]).is_err() {
                                        read_aborted = true;
                                        break;
                                    }
                                    vrep.disk_reread_bytes += n as u64;
                                    if let Some(h) = full_hasher.as_mut() {
                                        h.update(&scratch_buf[..n]);
                                    }
                                    for (i, ok) in verify_slice_group(
                                        &scratch_buf[..n],
                                        slice_size,
                                        &csums[sidx..sidx + g],
                                    )
                                    .into_iter()
                                    .enumerate()
                                    {
                                        if ok {
                                            matched_slices.push((
                                                sidx + i,
                                                offset + (i as u64) * set.slice_size,
                                                slice_size,
                                            ));
                                        } else {
                                            all_slices_ok = false;
                                        }
                                    }
                                    next_slice += g - 1;
                                    continue;
                                }

                                if scratch_buf.len() < want_len {
                                    scratch_buf.resize(want_len, 0);
                                }
                                if ef.read_exact(&mut scratch_buf[..want_len]).is_err() {
                                    read_aborted = true;
                                    break;
                                }
                                vrep.disk_reread_bytes += want_len as u64;
                                if let Some(h) = full_hasher.as_mut() {
                                    h.update(&scratch_buf[..want_len]);
                                }
                                if sidx < csums.len() {
                                    let ok = if !full_md5_verify && all_slices_ok {
                                        compute_slice_crc32(&scratch_buf[..want_len], slice_size)
                                            == csums[sidx].crc32
                                    } else {
                                        compute_slice_checksum(&scratch_buf[..want_len], slice_size)
                                            == csums[sidx]
                                    };
                                    if ok {
                                        matched_slices.push((sidx, offset, want_len));
                                    } else {
                                        all_slices_ok = false;
                                    }
                                } else {
                                    all_slices_ok = false;
                                }
                            }

                            if let Some(h) = full_hasher {
                                if !read_aborted
                                    && all_slices_ok
                                    && matched_slices.len() == num_slices
                                {
                                    let actual_full: [u8; 16] = h.finalize().into();
                                    if actual_full != desc.hash_full {
                                        let _ = matched_slices.pop();
                                    }
                                }
                            }
                        }
                    } else {
                        let Ok(mut ef) = File::open(extra_path) else {
                            continue;
                        };
                        if scratch_buf.len() < slice_size {
                            scratch_buf.resize(slice_size, 0);
                        }
                        for (sidx, expected_csum) in csums.iter().enumerate().take(num_slices) {
                            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                                return Err(NzbError::Cancelled);
                            }
                            let offset = (sidx as u64) * set.slice_size;
                            let want_len = ((desc.length - offset).min(set.slice_size)) as usize;
                            if offset >= extra_len || (extra_len - offset) < (want_len as u64) {
                                break;
                            }
                            if ef.read_exact(&mut scratch_buf[..want_len]).is_err() {
                                break;
                            }
                            vrep.disk_reread_bytes += want_len as u64;
                            if compute_slice_checksum(&scratch_buf[..want_len], slice_size)
                                == *expected_csum
                            {
                                matched_slices.push((sidx, offset, want_len));
                            }
                        }
                    }

                    if !matched_slices.is_empty() {
                        let z_csum = *zero_slice_csum
                            .get_or_insert_with(|| compute_slice_checksum(&[], slice_size));
                        let non_zero_matches = matched_slices
                            .iter()
                            .filter(|&&(sidx, _, _)| sidx < csums.len() && csums[sidx] != z_csum)
                            .count();
                        let can_claim_source = non_zero_matches > 0
                            || (target_is_all_zero
                                && matched_slices.len() == num_slices
                                && extra_len == desc.length
                                && num_slices > 0);

                        let st = &mut vrep.files[f_idx];
                        let still_damaged: HashSet<usize> =
                            st.damaged_slices.iter().copied().collect();
                        let mut newly_matched = HashSet::with_capacity(matched_slices.len());
                        for &(sidx, offset, want_len) in &matched_slices {
                            // Only record slices still damaged for non-claimable donors so later
                            // candidates never clobber earlier donors; a genuinely claimed source
                            // consolidates all of its own matching slices so exact obfuscated
                            // files still qualify for zero-copy atomic rename.
                            let is_damaged = still_damaged.contains(&sidx);
                            if is_damaged || can_claim_source {
                                st.relocated_slices.insert(
                                    sidx,
                                    Par2SliceLocation {
                                        source_path: extra_path.clone(),
                                        byte_offset: offset,
                                        byte_len: want_len,
                                    },
                                );
                                extra_last_match_end[e_idx] = Some(offset + want_len as u64);
                            }
                            if is_damaged {
                                newly_matched.insert(sidx);
                            }
                        }
                        if !newly_matched.is_empty() {
                            let before_dmg = st.damaged_slices.len();
                            st.damaged_slices.retain(|s| !newly_matched.contains(s));
                            let recovered = before_dmg - st.damaged_slices.len();
                            st.valid_slices += recovered;
                            vrep.valid_slices += recovered;
                            vrep.missing_or_damaged_slices =
                                vrep.missing_or_damaged_slices.saturating_sub(recovered);
                            st.needs_reconstruction = true;
                        }
                        if can_claim_source {
                            if st.matched_source_path.is_none() {
                                st.matched_source_path = Some(extra_path.clone());
                            }
                            st.needs_reconstruction = true;
                            if st.damaged_slices.is_empty() && extra_len == desc.length {
                                claimed_extra[e_idx] = true;
                                if verified_all_from_streaming {
                                    st.verified_without_reread = true;
                                }
                            }
                            break;
                        }
                    }
                } else if extra_len == desc.length {
                    let (ok, read_b) =
                        verify_file_md5_streaming(extra_path, desc.length, &desc.hash_full)?;
                    vrep.disk_reread_bytes += read_b;
                    if ok {
                        let st = &mut vrep.files[f_idx];
                        for sidx in 0..num_slices {
                            let offset = (sidx as u64) * set.slice_size;
                            let want_len = ((desc.length - offset).min(set.slice_size)) as usize;
                            st.relocated_slices.insert(
                                sidx,
                                Par2SliceLocation {
                                    source_path: extra_path.clone(),
                                    byte_offset: offset,
                                    byte_len: want_len,
                                },
                            );
                        }
                        let recovered = st.damaged_slices.len();
                        st.damaged_slices.clear();
                        st.valid_slices += recovered;
                        vrep.valid_slices += recovered;
                        vrep.missing_or_damaged_slices =
                            vrep.missing_or_damaged_slices.saturating_sub(recovered);
                        if st.matched_source_path.is_none() {
                            st.matched_source_path = Some(extra_path.clone());
                        }
                        st.needs_reconstruction = true;
                        claimed_extra[e_idx] = true;
                        break;
                    }
                }
            }
        }
    }

    // Step 2b: O(1) Rolling CRC32 sliding-window byte scan for shifted or unindexed slices.
    if vrep.missing_or_damaged_slices > 0 && slice_size >= 4 {
        let mut full_crc_map: FullSliceCrcMap = HashMap::new();
        let mut crc_bitmap: Box<Crc32Bitmap> = vec![0u64; 4096]
            .into_boxed_slice()
            .try_into()
            .expect("4096 u64 words");
        let mut tail_targets: Vec<TailSliceTarget> = Vec::new();
        let mut still_damaged: HashSet<(usize, usize)> = HashSet::new();

        for f_idx in 0..vrep.files.len() {
            if vrep.files[f_idx].unsafe_path {
                continue;
            }
            let Some(fid) = file_meta[f_idx].0 else {
                continue;
            };
            let Some(desc) = set.files.get(&fid) else {
                continue;
            };
            let Some(csums) = set.checksums.get(&fid) else {
                continue;
            };
            for &sidx in &vrep.files[f_idx].damaged_slices {
                if sidx >= csums.len() {
                    continue;
                }
                let offset = (sidx as u64) * set.slice_size;
                let expected_len = ((desc.length - offset).min(set.slice_size)) as usize;
                if expected_len == slice_size {
                    let crc = csums[sidx].crc32;
                    crc_bitmap_set(&mut crc_bitmap, crc);
                    full_crc_map
                        .entry(crc)
                        .or_default()
                        .push((f_idx, sidx, csums[sidx].md5));
                    still_damaged.insert((f_idx, sidx));
                } else if expected_len > 0 {
                    tail_targets.push(TailSliceTarget {
                        file_idx: f_idx,
                        local_idx: sidx,
                        byte_len: expected_len,
                        expected: csums[sidx],
                    });
                    still_damaged.insert((f_idx, sidx));
                }
            }
        }

        if !full_crc_map.is_empty() || !tail_targets.is_empty() {
            let mut roller = if !full_crc_map.is_empty() {
                Some(RollingCrc32::new(slice_size))
            } else {
                None
            };
            let mut scan_buf: Vec<u8> = Vec::new();
            let mut hits: Vec<SlidingScanHit> = Vec::new();

            // 1. Scan damaged or wrong-length canonical target files across their non-valid intervals.
            for f_idx in 0..vrep.files.len() {
                if still_damaged.is_empty() {
                    break;
                }
                if !vrep.files[f_idx].present || vrep.files[f_idx].unsafe_path {
                    continue;
                }
                let (Some(fid), Some(ref canonical_path), on_disk_len) = file_meta[f_idx] else {
                    continue;
                };
                let Some(desc) = set.files.get(&fid) else {
                    continue;
                };
                if vrep.files[f_idx].damaged_slices.is_empty() && on_disk_len == desc.length {
                    continue;
                }
                if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                    return Err(NzbError::Cancelled);
                }

                let num_slices = vrep.files[f_idx].total_slices;
                let mut intervals: Vec<DamagedByteInterval> = Vec::new();
                if !vrep.files[f_idx].damaged_slices.is_empty() {
                    let mut sorted_dmg = vrep.files[f_idx].damaged_slices.clone();
                    sorted_dmg.sort_unstable();
                    sorted_dmg.dedup();
                    let mut run_start = sorted_dmg[0];
                    let mut run_prev = sorted_dmg[0];
                    for &s in &sorted_dmg[1..] {
                        if s == run_prev + 1 {
                            run_prev = s;
                        } else {
                            let b_start = (run_start as u64) * set.slice_size;
                            let b_end = (((run_prev + 1) as u64) * set.slice_size).min(on_disk_len);
                            if b_end > b_start {
                                intervals.push(DamagedByteInterval {
                                    start: b_start,
                                    end: b_end,
                                    slice_run: Some((run_start, run_prev + 1)),
                                });
                            }
                            run_start = s;
                            run_prev = s;
                        }
                    }
                    let b_start = (run_start as u64) * set.slice_size;
                    let b_end = if run_prev + 1 == num_slices {
                        on_disk_len
                    } else {
                        (((run_prev + 1) as u64) * set.slice_size).min(on_disk_len)
                    };
                    if b_end > b_start {
                        let slice_run = if b_end <= desc.length {
                            Some((run_start, run_prev + 1))
                        } else {
                            None
                        };
                        intervals.push(DamagedByteInterval {
                            start: b_start,
                            end: b_end,
                            slice_run,
                        });
                    }
                } else if on_disk_len > desc.length {
                    intervals.push(DamagedByteInterval {
                        start: desc.length,
                        end: on_disk_len,
                        slice_run: None,
                    });
                }

                let mut last_match_end: Option<u64> = None;
                if let Some(r) = roller.as_mut() {
                    let mut ctx = SlidingScanContext {
                        slice_size,
                        crc_bitmap: &crc_bitmap,
                        full_crc_map: &full_crc_map,
                        still_damaged: &mut still_damaged,
                        hits: &mut hits,
                        cancel,
                    };
                    for interval in intervals {
                        let DamagedByteInterval {
                            start: b_start,
                            end: b_end,
                            slice_run,
                        } = interval;
                        if ctx.still_damaged.is_empty() {
                            break;
                        }
                        let range_len = b_end - b_start;
                        if range_len < slice_size as u64 {
                            continue;
                        }
                        // A single-slice exact canonical interval `[s*S..(s+1)*S)` was already
                        // verified for `(f_idx, s)` in Phase 1; skip if no other full target exists.
                        if let Some((rs, re)) = slice_run {
                            if re == rs + 1
                                && range_len == slice_size as u64
                                && !ctx
                                    .still_damaged
                                    .iter()
                                    .any(|&(tf, ts)| (tf, ts) != (f_idx, rs))
                            {
                                continue;
                            }
                            // Reuse Phase 1 cached bytes when the whole interval is already in memory.
                            let all_cached =
                                (rs..re).all(|s| phase1_damaged_cache.contains_key(&(f_idx, s)));
                            if all_cached {
                                let cached_total: usize = (rs..re)
                                    .map(|s| phase1_damaged_cache[&(f_idx, s)].len())
                                    .sum();
                                if cached_total as u64 == range_len {
                                    let mut mem_buf = Vec::with_capacity(cached_total);
                                    for s in rs..re {
                                        mem_buf
                                            .extend_from_slice(&phase1_damaged_cache[&(f_idx, s)]);
                                    }
                                    scan_buffer_sliding_window(
                                        &mem_buf,
                                        b_start,
                                        canonical_path,
                                        r,
                                        &mut ctx,
                                        &mut last_match_end,
                                    )?;
                                    continue;
                                }
                            }
                        }
                        scan_file_range_sliding_window(
                            canonical_path,
                            b_start,
                            b_end,
                            &mut scan_buf,
                            r,
                            &mut ctx,
                            &mut vrep.disk_reread_bytes,
                            &mut last_match_end,
                        )?;
                    }
                }

                check_tail_targets_in_file(
                    canonical_path,
                    on_disk_len,
                    Some(f_idx),
                    slice_size,
                    &tail_targets,
                    last_match_end,
                    &mut still_damaged,
                    &mut hits,
                    &mut vrep.disk_reread_bytes,
                    cancel,
                )?;
            }

            // 2. Scan every non-fully-claimed, non-excluded extra file in `work_dir`.
            for (e_idx, (extra_path, extra_len)) in extra_files.iter().enumerate() {
                if still_damaged.is_empty() {
                    break;
                }
                if claimed_extra[e_idx] || *extra_len == 0 {
                    continue;
                }
                let mut last_match_end = extra_last_match_end[e_idx];
                if let Some(r) = roller.as_mut() {
                    let mut ctx = SlidingScanContext {
                        slice_size,
                        crc_bitmap: &crc_bitmap,
                        full_crc_map: &full_crc_map,
                        still_damaged: &mut still_damaged,
                        hits: &mut hits,
                        cancel,
                    };
                    scan_file_range_sliding_window(
                        extra_path,
                        0,
                        *extra_len,
                        &mut scan_buf,
                        r,
                        &mut ctx,
                        &mut vrep.disk_reread_bytes,
                        &mut last_match_end,
                    )?;
                }

                check_tail_targets_in_file(
                    extra_path,
                    *extra_len,
                    None,
                    slice_size,
                    &tail_targets,
                    last_match_end,
                    &mut still_damaged,
                    &mut hits,
                    &mut vrep.disk_reread_bytes,
                    cancel,
                )?;
            }

            // Apply all discovered relocated/shifted slices back into `vrep.files`.
            if !hits.is_empty() {
                let mut recovered_by_file: HashMap<usize, HashSet<usize>> = HashMap::new();
                // Track non-canonical donor stats per missing target file (`!st.present &&
                // matched_source_path.is_none()`) so we only claim a genuine obfuscated/renamed
                // source file and never claim an incidental all-zero slice donor (e.g., a
                // zero-prefixed heuristic PAR2 recovery volume missing segment 0).
                let mut zero_slice_csum: Option<Par2SliceChecksum> = None;
                let extra_len_by_path: HashMap<&Path, u64> = extra_files
                    .iter()
                    .map(|(p, len)| (p.as_path(), *len))
                    .collect();
                // Per file_idx -> source_path -> (non_zero_hits, total_hits, all_sequential)
                let mut donor_stats: HashMap<usize, HashMap<PathBuf, (usize, usize, bool)>> =
                    HashMap::new();

                for hit in hits {
                    let (Some(fid), Some(ref canonical_path), on_disk_len) =
                        file_meta[hit.file_idx]
                    else {
                        continue;
                    };
                    let desc_len = set.files.get(&fid).map(|d| d.length).unwrap_or(0);
                    let canonical_off = (hit.local_idx as u64) * set.slice_size;
                    let st = &mut vrep.files[hit.file_idx];

                    let is_relocated = hit.source_path != *canonical_path
                        || hit.byte_offset != canonical_off
                        || !st.present
                        || on_disk_len != desc_len
                        || !st.damaged_slices.is_empty();
                    if is_relocated {
                        st.relocated_slices.insert(
                            hit.local_idx,
                            Par2SliceLocation {
                                source_path: hit.source_path.clone(),
                                byte_offset: hit.byte_offset,
                                byte_len: hit.byte_len,
                            },
                        );
                        st.needs_reconstruction = true;
                    }
                    if !st.present
                        && st.matched_source_path.is_none()
                        && !canonical_paths.contains(&hit.source_path)
                    {
                        let z_csum = *zero_slice_csum
                            .get_or_insert_with(|| compute_slice_checksum(&[], slice_size));
                        let is_zero_slice = set
                            .checksums
                            .get(&fid)
                            .and_then(|cs| cs.get(hit.local_idx))
                            .is_some_and(|c| *c == z_csum);
                        let entry = donor_stats
                            .entry(hit.file_idx)
                            .or_default()
                            .entry(hit.source_path)
                            .or_insert((0, 0, true));
                        if !is_zero_slice {
                            entry.0 += 1;
                        }
                        entry.1 += 1;
                        if hit.byte_offset != canonical_off {
                            entry.2 = false;
                        }
                    }
                    recovered_by_file
                        .entry(hit.file_idx)
                        .or_default()
                        .insert(hit.local_idx);
                }

                for (f_idx, donors) in donor_stats {
                    let (Some(fid), _, _) = file_meta[f_idx] else {
                        continue;
                    };
                    let Some(desc) = set.files.get(&fid) else {
                        continue;
                    };
                    let st = &mut vrep.files[f_idx];
                    if st.present || st.matched_source_path.is_some() {
                        continue;
                    }
                    let z_csum = *zero_slice_csum
                        .get_or_insert_with(|| compute_slice_checksum(&[], slice_size));
                    let target_is_all_zero = set.checksums.get(&fid).is_some_and(|cs| {
                        cs.len() >= st.total_slices
                            && cs.iter().take(st.total_slices).all(|c| *c == z_csum)
                    });

                    let best = donors
                        .into_iter()
                        .filter(|(path, (non_zero_hits, total_hits, all_seq))| {
                            if *non_zero_hits > 0 {
                                return true;
                            }
                            if target_is_all_zero
                                && *total_hits == st.total_slices
                                && *all_seq
                                && st.total_slices > 0
                            {
                                let len_matches = extra_len_by_path
                                    .get(path.as_path())
                                    .copied()
                                    .or_else(|| std::fs::metadata(path).ok().map(|m| m.len()))
                                    == Some(desc.length);
                                return len_matches;
                            }
                            false
                        })
                        .max_by(|(p1, (nz1, tot1, _)), (p2, (nz2, tot2, _))| {
                            let len1 =
                                extra_len_by_path.get(p1.as_path()).copied() == Some(desc.length);
                            let len2 =
                                extra_len_by_path.get(p2.as_path()).copied() == Some(desc.length);
                            (*nz1, *tot1, len1)
                                .cmp(&(*nz2, *tot2, len2))
                                .then_with(|| p2.cmp(p1))
                        })
                        .map(|(path, _)| path);
                    if let Some(best_path) = best {
                        st.matched_source_path = Some(best_path);
                    }
                }

                for (f_idx, rec_set) in recovered_by_file {
                    let st = &mut vrep.files[f_idx];
                    let before_dmg = st.damaged_slices.len();
                    st.damaged_slices.retain(|s| !rec_set.contains(s));
                    let recovered = before_dmg - st.damaged_slices.len();
                    st.valid_slices += recovered;
                    vrep.valid_slices += recovered;
                    vrep.missing_or_damaged_slices =
                        vrep.missing_or_damaged_slices.saturating_sub(recovered);
                }
            }
        }
    }

    for st in &mut vrep.files {
        st.damaged_slices.sort_unstable();
        st.damaged_slices.dedup();
    }

    vrep.available_recovery_slices = set.recovery_slices.len();
    let has_unsafe = vrep.files.iter().any(|f| f.unsafe_path);
    vrep.needs_repair = vrep.missing_or_damaged_slices > 0
        || has_unsafe
        || vrep.files.iter().any(|f| f.needs_reconstruction);
    vrep.repairable = !has_unsafe
        && (!vrep.needs_repair || vrep.available_recovery_slices >= vrep.missing_or_damaged_slices);

    Ok(())
}

/// Run Phase 1 PAR2 verification only (fast canonical-path + streaming verification, zero
/// extra-file scanning) with explicit worker thread limit (`0` = auto).
pub fn verify_par2_set_phase1_with_threads_cancellable(
    set: &Par2Set,
    work_dir: &Path,
    streaming: Option<&StreamingPar2Verifier>,
    full_md5: bool,
    max_threads: usize,
    cancel: Option<&AtomicBool>,
) -> Result<Par2VerifyReport> {
    let (vrep, _) =
        verify_par2_set_phase1_inner(set, work_dir, streaming, full_md5, max_threads, cancel)?;
    Ok(vrep)
}

/// Run Phase 1 PAR2 verification only (fast canonical-path + streaming verification, zero
/// extra-file scanning). Useful for multi-set jobs to verify all sets' canonical files first
/// before running Phase 2 with cross-set exclusions.
pub fn verify_par2_set_phase1_cancellable(
    set: &Par2Set,
    work_dir: &Path,
    streaming: Option<&StreamingPar2Verifier>,
    full_md5: bool,
    cancel: Option<&AtomicBool>,
) -> Result<Par2VerifyReport> {
    verify_par2_set_phase1_with_threads_cancellable(set, work_dir, streaming, full_md5, 0, cancel)
}

/// Run Phase 2 PAR2 verification (`hash_16k` rename match + rolling CRC32 sliding window) on an
/// existing Phase 1 report with optional [`StreamingPar2Verifier`] cache reuse for alias-bound
/// obfuscated files, skipping any extra files in `exclude_extra_files`.
pub fn verify_par2_set_phase2_with_streaming_cancellable(
    set: &Par2Set,
    work_dir: &Path,
    vrep: &mut Par2VerifyReport,
    streaming: Option<&StreamingPar2Verifier>,
    exclude_extra_files: &HashSet<PathBuf>,
    cancel: Option<&AtomicBool>,
) -> Result<()> {
    let empty_cache = Phase1DamagedCache::new();
    verify_par2_set_phase2_inner(
        set,
        work_dir,
        vrep,
        streaming,
        exclude_extra_files,
        &empty_cache,
        cancel,
    )
}

/// Run Phase 2 PAR2 verification (`hash_16k` rename match + rolling CRC32 sliding window) on an
/// existing Phase 1 report, skipping any extra files in `exclude_extra_files`.
pub fn verify_par2_set_phase2_cancellable(
    set: &Par2Set,
    work_dir: &Path,
    vrep: &mut Par2VerifyReport,
    exclude_extra_files: &HashSet<PathBuf>,
    cancel: Option<&AtomicBool>,
) -> Result<()> {
    verify_par2_set_phase2_with_streaming_cancellable(
        set,
        work_dir,
        vrep,
        None,
        exclude_extra_files,
        cancel,
    )
}

/// Verify all recovery files in a PAR2 set (Phase 1 followed by Phase 2 if repair is needed),
/// skipping any extra files in `exclude_extra_files` during Phase 2, with explicit worker thread
/// limit (`0` = auto).
pub fn verify_par2_set_with_exclusions_and_threads_cancellable(
    set: &Par2Set,
    work_dir: &Path,
    streaming: Option<&StreamingPar2Verifier>,
    full_md5: bool,
    exclude_extra_files: &HashSet<PathBuf>,
    max_threads: usize,
    cancel: Option<&AtomicBool>,
) -> Result<Par2VerifyReport> {
    let (mut vrep, phase1_damaged_cache) =
        verify_par2_set_phase1_inner(set, work_dir, streaming, full_md5, max_threads, cancel)?;
    if vrep.needs_repair {
        verify_par2_set_phase2_inner(
            set,
            work_dir,
            &mut vrep,
            streaming,
            exclude_extra_files,
            &phase1_damaged_cache,
            cancel,
        )?;
    }
    Ok(vrep)
}

/// Verify all recovery files in a PAR2 set (Phase 1 followed by Phase 2 if repair is needed),
/// skipping any extra files in `exclude_extra_files` during Phase 2.
pub fn verify_par2_set_with_exclusions_cancellable(
    set: &Par2Set,
    work_dir: &Path,
    streaming: Option<&StreamingPar2Verifier>,
    full_md5: bool,
    exclude_extra_files: &HashSet<PathBuf>,
    cancel: Option<&AtomicBool>,
) -> Result<Par2VerifyReport> {
    verify_par2_set_with_exclusions_and_threads_cancellable(
        set,
        work_dir,
        streaming,
        full_md5,
        exclude_extra_files,
        0,
        cancel,
    )
}

/// Verify all recovery files in a PAR2 set with explicit worker thread limit (`0` = auto) and
/// optional cooperative cancellation.
pub fn verify_par2_set_with_threads_cancellable(
    set: &Par2Set,
    work_dir: &Path,
    streaming: Option<&StreamingPar2Verifier>,
    full_md5_verify: bool,
    max_threads: usize,
    cancel: Option<&AtomicBool>,
) -> Result<Par2VerifyReport> {
    verify_par2_set_with_exclusions_and_threads_cancellable(
        set,
        work_dir,
        streaming,
        full_md5_verify,
        &HashSet::new(),
        max_threads,
        cancel,
    )
}

/// Verify all recovery files in a PAR2 set with optional cooperative cancellation.
pub fn verify_par2_set_cancellable(
    set: &Par2Set,
    work_dir: &Path,
    streaming: Option<&StreamingPar2Verifier>,
    full_md5_verify: bool,
    cancel: Option<&AtomicBool>,
) -> Result<Par2VerifyReport> {
    verify_par2_set_with_threads_cancellable(set, work_dir, streaming, full_md5_verify, 0, cancel)
}
