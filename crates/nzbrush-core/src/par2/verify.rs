use super::packets::{load_recovery_slices_and_metadata_from_files, Par2Set};
use super::streaming::{safe_par2_target_path, StreamingPar2Verifier};
use super::verify_phase1::{verify_par2_set_phase1_inner, Phase1DamagedCache};
pub use super::verify_phase1::{Par2FileVerifyStatus, Par2SliceLocation, Par2VerifyReport};
use super::verify_phase2::verify_par2_set_phase2_inner;
pub use super::verify_phase2::verify_file_md5_streaming;
#[cfg(test)]
pub(super) use super::verify_phase2::{
    scan_file_range_sliding_window, FullSliceCrcMap, SlidingScanContext,
};
use crate::error::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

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
        .any(|f| !f.ignored && (f.needs_reconstruction || (!f.present && !f.unsafe_path)));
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
    let (added, merged_structural_meta) =
        load_recovery_slices_and_metadata_from_files(set, &par2_paths, true)?;
    if merged_structural_meta && set.slice_size > 0 {
        let prev_ignored: HashSet<String> = report
            .files
            .iter()
            .filter(|f| f.ignored)
            .map(|f| f.filename.clone())
            .collect();
        let prev_reread = report.disk_reread_bytes;
        let mut refreshed =
            verify_par2_set_cancellable(set, work_dir, None, report.full_md5_verified, None)?;
        refreshed.disk_reread_bytes = refreshed.disk_reread_bytes.saturating_add(prev_reread);
        if !prev_ignored.is_empty() {
            for f in &mut refreshed.files {
                if prev_ignored.contains(&f.filename) {
                    f.ignored = true;
                }
            }
            refreshed.missing_or_damaged_slices = refreshed
                .files
                .iter()
                .filter(|f| !f.ignored)
                .map(|f| f.damaged_slices.len())
                .sum();
            let has_unsafe = refreshed.files.iter().any(|f| f.unsafe_path);
            refreshed.needs_repair = refreshed.missing_or_damaged_slices > 0
                || has_unsafe
                || refreshed
                    .files
                    .iter()
                    .any(|f| !f.ignored && (f.needs_reconstruction || (!f.present && !f.unsafe_path)));
        }
        *report = refreshed;
    }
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
    /// Extra/obfuscated source paths removed after staging copy reconstruction.
    #[serde(default)]
    pub removed_extra_sources: Vec<PathBuf>,
    /// True when the entire repair consisted exclusively of zero-copy atomic renames
    /// (`repaired_slices == 0`, 0 bytes copied, 0 files truncated or deleted).
    #[serde(default)]
    pub all_zero_copy_renames: bool,
    /// Number of horizontal stripes executed across damaged slices (`0` for pure rename/copy).
    #[serde(default)]
    pub stripes: usize,
    /// Stripe buffer length in bytes used during Reed-Solomon reconstruction.
    #[serde(default)]
    pub stripe_size: usize,
    /// Wall-clock milliseconds spent waiting on input/recovery disk reads.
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
