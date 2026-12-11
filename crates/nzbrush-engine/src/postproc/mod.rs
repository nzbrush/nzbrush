mod archive_ops;
mod fs_ops;
#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) use fs_ops::cleanup_target_fs_staging_dirs_for_job;
pub(crate) use fs_ops::{
    collect_intact_prefix_paths, collect_intact_prefix_paths_for_files, is_par2_file_path,
    is_primary_par2_file_path, sanitize_error_paths_for_config,
    sweep_orphaned_target_fs_staging_dirs,
};

use archive_ops::{
    collect_rar_candidates, find_archive_entrypoints_with_passwords, needs_pre_unpack_rar_recovery,
    record_extract_password_meta, run_extract_in_blocking, run_nested_par2_verify_and_repair,
    run_rar_recovery_in_dir, NestedPar2Mutations, NestedPar2Outcome,
};
use fs_ops::{
    append_broken_suffix, collect_damaged_par2_paths, find_par2_files_with_intact, find_sfv_files,
    list_non_meta_files, move_dir_contents, nearest_existing_ancestor,
    paths_on_different_filesystems, publish_directory, resolve_job_target_dir,
    stage_file_for_publish, stage_file_hardlink_or_copy, unique_dir_path, unique_file_path,
    verify_sfv_files, StagingDirGuard,
};

use crate::fault::FaultInjector;
use crate::scripts::{run_post_proc_script, PostProcScriptContext};
use nzbrush_core::archive::{
    detect_archive_format, parse_7z_volume_path, parse_rar_volume_name,
    resolve_password_candidates, strip_dedup_numeric_suffix, ArchiveFormat, ExtractOptions,
    ExtractOutcome, ExtractReport, PasswordCandidate,
};
use nzbrush_core::config::{Config, EncryptedArchivePolicy, PostProcessLevel, UnwantedExtAction};
use nzbrush_core::error::{NzbError, Result};
use nzbrush_core::par2::{
    apply_quick_check_ext_ignore, compute_file_prefix_16k_md5, disambiguate_par2_target_filenames,
    is_quick_check_ignored_file, load_par2_files, par2_report_owned_paths, refresh_recovery_slices,
    repair_par2_set_cancellable, safe_par2_target_path, update_report_recovery_slices,
    verify_par2_set_phase1_with_threads_cancellable,
    verify_par2_set_phase2_with_streaming_cancellable,
    verify_par2_set_with_exclusions_and_threads_cancellable,
    verify_par2_set_with_threads_cancellable, Par2RecoverySliceData, Par2RepairReport, Par2Set,
    Par2VerifyReport, StreamingPar2Verifier,
};
use nzbrush_core::rar_recovery::{is_rar_rev_file, RarRecoveryReport};
use nzbrush_core::sorting::{
    assert_within_allowed_roots, collect_files_recursive, contains_disc_structure,
    plan_file_sort_in_root, run_cleanup_and_checks, select_deobfuscation_target,
    unwrap_single_wrapper_dir,
};
use nzbrush_core::state::{
    strip_dedup_filename_suffix, JobFileRecord, JobRecord, JobSegmentRecord, JobStatus,
    PostProcCheckpoint, PostProcCheckpointFile, ScriptLogRecord, SegmentState, StageLogEntry,
    StateStore,
};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tracing::Instrument;

pub(super) fn format_capped_list<S: AsRef<str>>(items: &[S], limit: usize) -> String {
    if items.is_empty() {
        return "[]".to_string();
    }
    let mut parts: Vec<String> = items
        .iter()
        .take(limit)
        .map(|s| s.as_ref().to_string())
        .collect();
    if items.len() > limit {
        parts.push(format!("(+{} more)", items.len() - limit));
    }
    format!("[{}]", parts.join(", "))
}

pub(super) fn map_par2_index_files(par2_paths: &[PathBuf]) -> HashMap<[u8; 16], String> {
    use std::io::Read;
    let mut map: HashMap<[u8; 16], String> = HashMap::new();
    for p in par2_paths {
        let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let Ok(mut f) = std::fs::File::open(p) else {
            continue;
        };
        let mut hdr = [0u8; 48];
        if f.read_exact(&mut hdr).is_ok() && &hdr[0..8] == b"PAR2\0PKT" {
            let mut sid = [0u8; 16];
            sid.copy_from_slice(&hdr[32..48]);
            let is_vol = fname.to_ascii_lowercase().contains(".vol");
            match map.get(&sid) {
                None => {
                    map.insert(sid, fname.to_string());
                }
                Some(prev) => {
                    let prev_is_vol = prev.to_ascii_lowercase().contains(".vol");
                    if (prev_is_vol && !is_vol)
                        || (prev_is_vol == is_vol && fname.len() < prev.len())
                    {
                        map.insert(sid, fname.to_string());
                    }
                }
            }
        }
    }
    map
}

fn merge_par2_sets(target: &mut HashMap<[u8; 16], Par2Set>, incoming: HashMap<[u8; 16], Par2Set>) {
    for (sid, h_set) in incoming {
        match target.get_mut(&sid) {
            None => {
                target.insert(sid, h_set);
            }
            Some(existing) => {
                if existing.slice_size == 0 && h_set.slice_size > 0 {
                    existing.slice_size = h_set.slice_size;
                }
                if existing.recovery_file_ids.is_empty() && !h_set.recovery_file_ids.is_empty() {
                    existing.recovery_file_ids = h_set.recovery_file_ids;
                }
                if existing.non_recovery_file_ids.is_empty()
                    && !h_set.non_recovery_file_ids.is_empty()
                {
                    existing.non_recovery_file_ids = h_set.non_recovery_file_ids;
                }
                for (fid, desc) in h_set.files {
                    existing.files.entry(fid).or_insert(desc);
                }
                for (fid, csums) in h_set.checksums {
                    existing.checksums.entry(fid).or_insert(csums);
                }
                for (exp, slice_data) in h_set.recovery_slices {
                    existing.recovery_slices.entry(exp).or_insert(slice_data);
                }
                if existing.creator.is_none() {
                    existing.creator = h_set.creator;
                }
            }
        }
    }
}

/// Returns `true` when `set` contains usable PAR2 index metadata (`Main` packet with non-zero
/// `slice_size`, at least one recovery file ID, and `FileDesc` packets for all recovery files).
pub(crate) fn par2_set_has_complete_index(set: &Par2Set) -> bool {
    set.slice_size > 0
        && !set.recovery_file_ids.is_empty()
        && set
            .recovery_file_ids
            .iter()
            .all(|fid| set.files.contains_key(fid))
}

fn insert_normalized_path(set: &mut HashSet<PathBuf>, path: PathBuf) {
    if let Ok(canon) = std::fs::canonicalize(&path) {
        set.insert(canon);
    }
    set.insert(path);
}

fn path_matches_path_set(set: &HashSet<PathBuf>, path: &Path) -> bool {
    if set.contains(path) {
        return true;
    }
    if let Ok(canon) = std::fs::canonicalize(path) {
        if set.contains(&canon) {
            return true;
        }
    }
    if path.is_file() {
        for candidate in set {
            if candidate.is_file() && paths_refer_to_same_file(path, candidate) {
                return true;
            }
        }
    }
    false
}

/// O(1) membership index for matching filesystem paths by exact path, canonical path, or Unix
/// `(dev, ino)` device+inode identity (avoiding `O(N * M)` linear `stat` scans in publish loops).
pub(super) struct PathMatchIndex {
    exact: HashSet<PathBuf>,
    #[cfg(unix)]
    dev_inos: HashSet<(u64, u64)>,
}

impl PathMatchIndex {
    pub(super) fn from_set(paths: &HashSet<PathBuf>) -> Self {
        let mut exact = HashSet::with_capacity(paths.len().saturating_mul(2));
        #[cfg(unix)]
        let mut dev_inos = HashSet::with_capacity(paths.len());

        for p in paths {
            exact.insert(p.clone());
            if let Ok(canon) = std::fs::canonicalize(p) {
                exact.insert(canon);
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if let Ok(meta) = std::fs::metadata(p) {
                    if meta.is_file() {
                        dev_inos.insert((meta.dev(), meta.ino()));
                    }
                }
            }
        }

        Self {
            exact,
            #[cfg(unix)]
            dev_inos,
        }
    }

    pub(super) fn contains(&self, path: &Path) -> bool {
        if self.exact.is_empty() {
            return false;
        }
        if self.exact.contains(path) {
            return true;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if !self.dev_inos.is_empty() {
                if let Ok(meta) = std::fs::metadata(path) {
                    if meta.is_file() && self.dev_inos.contains(&(meta.dev(), meta.ino())) {
                        return true;
                    }
                }
            }
            false
        }
        #[cfg(not(unix))]
        {
            if let Ok(canon) = std::fs::canonicalize(path) {
                if self.exact.contains(&canon) {
                    return true;
                }
            }
            false
        }
    }
}

fn paths_refer_to_same_dir(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

/// Returns `true` when an absent (`!work_dir.join(filename).exists()`) incomplete NZB file entry
/// is a numeric-dedup sibling of a volume already extracted as part of a multi-volume RAR set in
/// the same directory (e.g. absent `nr.part2.rar` rescued by extracted `nr.part2.1.rar`, or
/// absent redundant duplicate `nr.part4.1.rar` alongside extracted `nr.part4.rar`).
///
/// Safety invariants:
/// - Never exempts any file that exists on disk (even damaged or zero-byte).
/// - Never exempts standalone single-volume archives (e.g. `pack.rar` vs `pack.1.rar`): the
///   extracted set in `archive_source_files` must contain at least 2 distinct volume orders
///   sharing the same `(scheme, stem)` in the same directory.
/// - Never exempts a missing volume of an unextracted distinct multi-volume archive set (e.g.
///   absent `nr.part4.1.rar` when unextracted `nr.part1.1.rar`..`nr.part3.1.rar` sit on disk
///   outside `archive_source_files`, or absent `nr.part4.rar` when unextracted `nr.part1..3.rar`
///   sit on disk outside `archive_source_files`).
pub(super) fn is_absent_multivolume_archive_dedup_sibling(
    work_dir: &Path,
    filename: &str,
    archive_source_files: &HashSet<PathBuf>,
) -> bool {
    let fpath = work_dir.join(filename);
    if fpath.exists() {
        return false;
    }
    let f_parent = fpath.parent().unwrap_or(work_dir);
    let Some(f_leaf) = fpath.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    let f_leaf_lower = f_leaf.to_ascii_lowercase();
    let f_base_lower = match strip_dedup_numeric_suffix(&f_leaf_lower) {
        Some((base, _)) => base,
        None => f_leaf_lower.clone(),
    };
    let Some(f_parsed) = parse_rar_volume_name(&f_base_lower) else {
        return false;
    };

    let mut has_extracted_sibling = false;
    let mut extracted_set_orders: HashSet<usize> = HashSet::new();
    for src in archive_source_files {
        let src_parent = src.parent().unwrap_or_else(|| Path::new(""));
        if !paths_refer_to_same_dir(src_parent, f_parent) {
            continue;
        }
        let Some(src_leaf_lower) = src
            .file_name()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
        else {
            continue;
        };
        let src_base_lower = match strip_dedup_numeric_suffix(&src_leaf_lower) {
            Some((base, _)) => base,
            None => src_leaf_lower.clone(),
        };
        if let Some(sp) = parse_rar_volume_name(&src_base_lower) {
            if sp.scheme == f_parsed.scheme && sp.stem.eq_ignore_ascii_case(f_parsed.stem) {
                extracted_set_orders.insert(sp.order);
            }
        }
        if src_base_lower == f_base_lower && src_leaf_lower != f_leaf_lower {
            has_extracted_sibling = true;
        }
    }

    if !has_extracted_sibling || extracted_set_orders.len() < 2 {
        return false;
    }

    // Reject if any unextracted volume of the same RAR set remains on disk outside
    // `archive_source_files` (protecting incomplete distinct 2nd archive sets such as
    // `nr.part1.1..part3.1.rar` on disk with absent `nr.part4.1.rar`).
    let Ok(entries) = std::fs::read_dir(f_parent) else {
        return false;
    };
    for entry in entries.flatten() {
        let entry_path = entry.path();
        if !entry_path.is_file() {
            continue;
        }
        if path_matches_path_set(archive_source_files, &entry_path) {
            continue;
        }
        let entry_leaf_lower = entry.file_name().to_string_lossy().to_ascii_lowercase();
        let entry_base_lower = match strip_dedup_numeric_suffix(&entry_leaf_lower) {
            Some((base, _)) => base,
            None => entry_leaf_lower,
        };
        if let Some(ep) = parse_rar_volume_name(&entry_base_lower) {
            if ep.scheme == f_parsed.scheme && ep.stem.eq_ignore_ascii_case(f_parsed.stem) {
                return false;
            }
        }
    }

    true
}

/// Verify byte-for-byte that an incomplete duplicate file `dup_path` is genuinely a duplicate
/// copy of `base_path` (same or smaller length, matching `actual_total_size` when known, and
/// every `SegmentState::Verified` range—or every non-zero 512-byte block if no verified ranges
/// are recorded—matches `base_path` byte-for-byte with at least one matched non-zero byte).
#[cfg(test)]
pub(super) fn is_content_verified_duplicate_of_base(
    dup_path: &Path,
    base_path: &Path,
    actual_total_size: Option<u64>,
    segs: &[JobSegmentRecord],
) -> bool {
    is_content_verified_duplicate_of_base_with_zero_opt(
        dup_path,
        base_path,
        actual_total_size,
        segs,
        false,
    )
}

/// Like [`is_content_verified_duplicate_of_base`], but when `allow_all_zero_verified` is `true`
/// (only when an SFV file independently proved `base_path` matches the canonical target's exact
/// CRC32), allows the verified-segment branch to succeed even if every verified byte is `0x00`
/// (while still verifying every verified segment byte-for-byte against `base_path`).
pub(super) fn is_content_verified_duplicate_of_base_with_zero_opt(
    dup_path: &Path,
    base_path: &Path,
    actual_total_size: Option<u64>,
    segs: &[JobSegmentRecord],
    allow_all_zero_verified: bool,
) -> bool {
    use std::io::{Read, Seek, SeekFrom};

    if paths_refer_to_same_file(dup_path, base_path) {
        return false;
    }
    let (Ok(dup_meta), Ok(base_meta)) = (std::fs::metadata(dup_path), std::fs::metadata(base_path))
    else {
        return false;
    };
    if !dup_meta.is_file() || !base_meta.is_file() {
        return false;
    }
    let dup_len = dup_meta.len();
    let base_len = base_meta.len();
    if dup_len == 0 || base_len == 0 || dup_len > base_len {
        return false;
    }
    if actual_total_size.is_some_and(|sz| sz != base_len) {
        return false;
    }

    let (Ok(mut dup_file), Ok(mut base_file)) = (
        std::fs::File::open(dup_path),
        std::fs::File::open(base_path),
    ) else {
        return false;
    };

    let mut verified_ranges: Vec<(u64, u64)> = Vec::new();
    let mut any_verified_missing_bounds = false;
    for s in segs {
        if s.state != SegmentState::Verified {
            continue;
        }
        match (s.offset, s.decoded_len) {
            (Some(off), Some(dlen)) if dlen > 0 => verified_ranges.push((off, dlen)),
            (Some(_), Some(0)) => {}
            _ => any_verified_missing_bounds = true,
        }
    }

    const BUF_LEN: usize = 64 * 1024;
    let mut dup_buf = vec![0u8; BUF_LEN];
    let mut base_buf = vec![0u8; BUF_LEN];

    if !verified_ranges.is_empty() && !any_verified_missing_bounds {
        verified_ranges.sort_unstable_by_key(|&(off, _)| off);
        let mut matched_bytes: u64 = 0;
        let mut matched_nonzero_bytes: u64 = 0;
        for (off, dlen) in verified_ranges {
            let Some(end) = off.checked_add(dlen) else {
                return false;
            };
            if end > dup_len || end > base_len {
                return false;
            }
            if dup_file.seek(SeekFrom::Start(off)).is_err()
                || base_file.seek(SeekFrom::Start(off)).is_err()
            {
                return false;
            }
            let mut rem = dlen;
            while rem > 0 {
                let n = rem.min(BUF_LEN as u64) as usize;
                if dup_file.read_exact(&mut dup_buf[..n]).is_err()
                    || base_file.read_exact(&mut base_buf[..n]).is_err()
                {
                    return false;
                }
                if dup_buf[..n] != base_buf[..n] {
                    return false;
                }
                matched_bytes = matched_bytes.saturating_add(n as u64);
                matched_nonzero_bytes = matched_nonzero_bytes
                    .saturating_add(dup_buf[..n].iter().filter(|&&b| b != 0).count() as u64);
                rem -= n as u64;
            }
        }
        return matched_bytes > 0 && (allow_all_zero_verified || matched_nonzero_bytes > 0);
    }

    // Fallback when segment offsets/decoded_len were not recorded: verify every non-zero
    // 512-byte block on disk matches `base_path`, requiring at least one matched non-zero block.
    const BLOCK_LEN: usize = 512;
    let mut matched_nonzero_blocks = 0usize;
    let mut rem = dup_len;
    while rem > 0 {
        let n = rem.min(BUF_LEN as u64) as usize;
        if dup_file.read_exact(&mut dup_buf[..n]).is_err()
            || base_file.read_exact(&mut base_buf[..n]).is_err()
        {
            return false;
        }
        for (db, bb) in dup_buf[..n]
            .chunks(BLOCK_LEN)
            .zip(base_buf[..n].chunks(BLOCK_LEN))
        {
            if db.iter().any(|&b| b != 0) {
                if db != bb {
                    return false;
                }
                matched_nonzero_blocks += 1;
            }
        }
        rem -= n as u64;
    }
    matched_nonzero_blocks > 0
}

fn count_incomplete_segments(segs: &[JobSegmentRecord]) -> usize {
    let missing_or_failed = segs
        .iter()
        .filter(|s| matches!(s.state, SegmentState::Missing | SegmentState::Failed))
        .count();
    let has_verified = segs.iter().any(|s| s.state == SegmentState::Verified);
    let pending_count = segs
        .iter()
        .filter(|s| s.state == SegmentState::Pending)
        .count();
    missing_or_failed
        + if has_verified && pending_count > 0 {
            pending_count
        } else {
            0
        }
}

/// Returns true when every NZB-listed segment of `file` downloaded and passed yEnc segment
/// verification, yet `FileAssembler::finalize()` never marked the file completed (for example,
/// when an NZB omits middle/trailing `<segment>` entries leaving a coverage gap, or whole-file
/// CRC32 / size-conflict verification failed).
pub(super) fn file_has_incomplete_assembly(
    file: &JobFileRecord,
    segs: &[JobSegmentRecord],
) -> bool {
    !file.completed && !segs.is_empty() && segs.iter().all(|s| s.state == SegmentState::Verified)
}

fn reconstructed_size_compatible(declared_bytes: u64, seg_count: usize, recon_len: u64) -> bool {
    if declared_bytes == 0 || recon_len == 0 {
        return true;
    }
    let min_wire = recon_len.saturating_mul(90) / 100;
    let max_wire = recon_len
        .saturating_mul(215)
        .saturating_div(100)
        .saturating_add((seg_count as u64).saturating_mul(4096));
    declared_bytes >= min_wire && declared_bytes <= max_wire
}

pub(super) fn consume_matching_reconstructed_spec(
    specs: &mut Vec<(String, u64)>,
    filename: &str,
    declared_bytes: u64,
    seg_count: usize,
) -> bool {
    let norm_fname = filename.replace('\\', "/");
    if let Some(idx) = specs.iter().position(|(recon_name, recon_len)| {
        norm_fname.eq_ignore_ascii_case(&recon_name.replace('\\', "/"))
            && reconstructed_size_compatible(declared_bytes, seg_count, *recon_len)
    }) {
        specs.remove(idx);
        return true;
    }
    if Path::new(filename).extension().is_none() {
        if let Some(idx) = specs.iter().position(|(_, recon_len)| {
            reconstructed_size_compatible(declared_bytes, seg_count, *recon_len)
        }) {
            specs.remove(idx);
            return true;
        }
    }
    false
}

fn record_rar_repaired_paths(
    work_dir: &Path,
    rrep: &RarRecoveryReport,
    repaired_paths: &mut HashSet<PathBuf>,
) {
    for p in rrep
        .repaired_volumes
        .iter()
        .chain(rrep.reconstructed_volumes.iter())
    {
        let resolved = if p.is_absolute() {
            p.clone()
        } else {
            work_dir.join(p)
        };
        insert_normalized_path(repaired_paths, resolved);
    }
}

fn append_repair_stage_actions(stages: &mut Vec<StageLogEntry>, actions: Vec<String>) {
    if actions.is_empty() {
        return;
    }
    if let Some(stage) = stages.iter_mut().rev().find(|s| s.name == "Repair") {
        stage.actions.extend(actions);
    } else {
        stages.push(StageLogEntry {
            name: "Repair".into(),
            actions,
        });
    }
}

fn dedup_base_key(filename: &str) -> String {
    strip_dedup_filename_suffix(filename)
        .unwrap_or_else(|| filename.to_string())
        .replace('\\', "/")
        .to_lowercase()
}

#[derive(Clone)]
struct IntactSiblingCandidate {
    filename: String,
    file_index: Option<usize>,
    path: PathBuf,
    is_par2_covered: bool,
    is_rar_repaired: bool,
}

struct VerifiedDamagedDuplicate {
    dup_name: String,
    dup_file_index: usize,
    ref_name: String,
    dup_path: PathBuf,
    incomplete_segs: usize,
    total_segs: usize,
    ref_is_par2: bool,
}

struct VerifiedPrimaryReplacement {
    damaged_name: String,
    damaged_file_index: usize,
    damaged_path: PathBuf,
    ref_name: String,
    ref_file_index: Option<usize>,
    ref_path: PathBuf,
    incomplete_segs: usize,
    total_segs: usize,
    ref_is_par2: bool,
}

#[allow(clippy::too_many_arguments)]
fn collect_intact_sibling_candidates(
    store: &StateStore,
    nzo_id: &str,
    work_dir: &Path,
    job_files: &[JobFileRecord],
    par2_covered_paths: &HashSet<PathBuf>,
    rar_repaired_paths: &HashSet<PathBuf>,
    broken_output_files: &HashSet<PathBuf>,
    par2_broken_covered_paths: &HashSet<PathBuf>,
    par2_detected_paths: &HashSet<PathBuf>,
    claimed_protected_paths: &HashSet<PathBuf>,
) -> Result<HashMap<String, Vec<IntactSiblingCandidate>>> {
    let mut map: HashMap<String, Vec<IntactSiblingCandidate>> = HashMap::new();
    let push_candidate = |buckets: &mut HashMap<String, Vec<IntactSiblingCandidate>>,
                          key: String,
                          cand: IntactSiblingCandidate| {
        let bucket = buckets.entry(key).or_default();
        if !bucket
            .iter()
            .any(|existing| paths_refer_to_same_file(&existing.path, &cand.path))
        {
            bucket.push(cand);
        }
    };

    for other in job_files {
        if other.deleted || other.is_par2 || other.is_par2_recovery {
            continue;
        }
        if is_rar_rev_file(Path::new(&other.filename)) {
            continue;
        }
        let other_path = work_dir.join(&other.filename);
        if !other_path.is_file() {
            continue;
        }
        if path_matches_path_set(broken_output_files, &other_path)
            || path_matches_path_set(par2_broken_covered_paths, &other_path)
        {
            continue;
        }
        if path_matches_path_set(par2_detected_paths, &other_path)
            && !path_matches_path_set(claimed_protected_paths, &other_path)
        {
            continue;
        }
        let is_par2_covered = path_matches_path_set(par2_covered_paths, &other_path);
        let is_rar_repaired = path_matches_path_set(rar_repaired_paths, &other_path);
        let is_completed_intact = if !is_par2_covered && !is_rar_repaired && other.completed {
            let size_ok = std::fs::metadata(&other_path)
                .map(|m| {
                    m.is_file()
                        && other
                            .actual_total_size
                            .map_or(m.len() > 0, |sz| sz > 0 && m.len() == sz)
                })
                .unwrap_or(false);
            if size_ok {
                let other_segs = store.get_file_segments(nzo_id, other.file_index)?;
                count_incomplete_segments(&other_segs) == 0
            } else {
                false
            }
        } else {
            false
        };
        if !(is_par2_covered || is_rar_repaired || is_completed_intact) {
            continue;
        }
        let cand = IntactSiblingCandidate {
            filename: other.filename.clone(),
            file_index: Some(other.file_index),
            path: other_path,
            is_par2_covered,
            is_rar_repaired,
        };
        let base_key = dedup_base_key(&other.filename);
        let exact_key = other.filename.replace('\\', "/").to_lowercase();
        push_candidate(&mut map, base_key.clone(), cand.clone());
        if exact_key != base_key {
            push_candidate(&mut map, exact_key, cand);
        }
    }

    // Also include PAR2-covered regular files on disk under `work_dir` that may have been
    // reconstructed from scratch under a canonical PAR2 filename not listed in `job_files`.
    let canon_work_dir = std::fs::canonicalize(work_dir).ok();
    let mut sorted_par2_covered: Vec<&PathBuf> = par2_covered_paths.iter().collect();
    sorted_par2_covered.sort();
    for p in sorted_par2_covered {
        if !p.is_file()
            || path_matches_path_set(broken_output_files, p)
            || path_matches_path_set(par2_broken_covered_paths, p)
        {
            continue;
        }
        let Some(rel) = path_rel_forward_slash(work_dir, p).or_else(|| {
            canon_work_dir
                .as_deref()
                .and_then(|cw| path_rel_forward_slash(cw, p))
        }) else {
            continue;
        };
        let cand_path = work_dir.join(&rel);
        if !cand_path.is_file() {
            continue;
        }
        let cand = IntactSiblingCandidate {
            filename: rel.clone(),
            file_index: None,
            path: cand_path,
            is_par2_covered: true,
            is_rar_repaired: false,
        };
        let base_key = dedup_base_key(&rel);
        let exact_key = rel.to_lowercase();
        push_candidate(&mut map, base_key.clone(), cand.clone());
        if exact_key != base_key {
            push_candidate(&mut map, exact_key, cand);
        }
    }

    for bucket in map.values_mut() {
        bucket.sort_by(|a, b| {
            b.is_par2_covered
                .cmp(&a.is_par2_covered)
                .then_with(|| b.is_rar_repaired.cmp(&a.is_rar_repaired))
                .then_with(|| {
                    let a_unsuffixed = strip_dedup_filename_suffix(&a.filename).is_none();
                    let b_unsuffixed = strip_dedup_filename_suffix(&b.filename).is_none();
                    b_unsuffixed.cmp(&a_unsuffixed)
                })
                .then_with(|| {
                    a.file_index
                        .unwrap_or(usize::MAX)
                        .cmp(&b.file_index.unwrap_or(usize::MAX))
                })
                .then_with(|| a.filename.cmp(&b.filename))
        });
    }

    Ok(map)
}

fn lookup_intact_siblings<'a>(
    siblings_map: &'a HashMap<String, Vec<IntactSiblingCandidate>>,
    f_base_key: &str,
    f_exact_lower: &str,
) -> Vec<&'a IntactSiblingCandidate> {
    let mut candidates: Vec<&IntactSiblingCandidate> = Vec::new();
    if let Some(list) = siblings_map.get(f_base_key) {
        candidates.extend(list.iter());
    }
    if f_exact_lower != f_base_key {
        if let Some(list) = siblings_map.get(f_exact_lower) {
            for cand in list {
                if !candidates
                    .iter()
                    .any(|c| paths_refer_to_same_file(&c.path, &cand.path))
                {
                    candidates.push(cand);
                }
            }
        }
    }
    candidates
}

/// Record every source and canonical target path verified or repaired by `vrep` / `rrep` so the
/// pre-publish completeness gate recognizes PAR2-remediated files (both before and after rename).
fn record_par2_covered_paths(
    work_dir: &Path,
    set: &Par2Set,
    vrep: &Par2VerifyReport,
    rrep: Option<&Par2RepairReport>,
    covered: &mut HashSet<PathBuf>,
    reconstructed_from_scratch: &mut Vec<(String, u64)>,
) {
    for f in &vrep.files {
        if let Some(ref src) = f.matched_source_path {
            insert_normalized_path(covered, src.clone());
        }
        if !f.unsafe_path {
            let target_path = safe_par2_target_path(work_dir, &f.filename).ok();
            if let Some(ref tp) = target_path {
                insert_normalized_path(covered, tp.clone());
            }
            if rrep.is_some_and(|rep| rep.verified_after_repair)
                && !f.present
                && f.matched_source_path.is_none()
                && !f.ignored
            {
                let expected_len = set
                    .files
                    .values()
                    .find(|d| d.filename == f.filename)
                    .map(|d| d.length)
                    .or_else(|| {
                        target_path
                            .as_ref()
                            .and_then(|p| std::fs::metadata(p).ok())
                            .map(|m| m.len())
                    })
                    .unwrap_or(0);
                reconstructed_from_scratch.push((f.filename.clone(), expected_len));
            }
        }
    }
    if let Some(rep) = rrep {
        for repaired_name in &rep.repaired_files {
            if let Ok(target_path) = safe_par2_target_path(work_dir, repaired_name) {
                insert_normalized_path(covered, target_path);
            }
        }
    }
}

#[derive(Debug, Clone)]
struct Par2SourceFileInfo {
    path: PathBuf,
    has_metadata: bool,
    has_recovery_slices: bool,
}

#[derive(Default)]
struct LoadedPar2Sets {
    sets: HashMap<[u8; 16], Par2Set>,
    primary_set_ids: HashSet<[u8; 16]>,
    heuristic_sources_by_set: HashMap<[u8; 16], Vec<PathBuf>>,
    sources_by_set: HashMap<[u8; 16], Vec<Par2SourceFileInfo>>,
}

async fn load_discovered_par2_sets(par2_paths: Vec<PathBuf>) -> Result<LoadedPar2Sets> {
    let span = tracing::Span::current();
    tokio::task::spawn_blocking(move || {
        let _enter = span.enter();
        let mut primary_par2_paths = Vec::with_capacity(par2_paths.len());
        let mut heuristic_par2_paths = Vec::new();
        let mut has_any_non_par2_ext = false;
        for p in &par2_paths {
            if !p
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("par2"))
            {
                has_any_non_par2_ext = true;
            }
            if is_primary_par2_file_path(p) {
                primary_par2_paths.push(p.clone());
            } else {
                heuristic_par2_paths.push(p.clone());
            }
        }

        if heuristic_par2_paths.is_empty() && !has_any_non_par2_ext {
            let sets = load_par2_files(&par2_paths)?;
            let primary_set_ids: HashSet<[u8; 16]> = sets.keys().copied().collect();
            return Ok::<_, NzbError>(LoadedPar2Sets {
                sets,
                primary_set_ids,
                heuristic_sources_by_set: HashMap::new(),
                sources_by_set: HashMap::new(),
            });
        }

        let mut sources_by_set: HashMap<[u8; 16], Vec<Par2SourceFileInfo>> = HashMap::new();
        let mut sets: HashMap<[u8; 16], Par2Set> = if primary_par2_paths.is_empty() {
            HashMap::new()
        } else if !has_any_non_par2_ext {
            load_par2_files(&primary_par2_paths)?
        } else {
            let mut merged = HashMap::new();
            for pp in &primary_par2_paths {
                let p_sets = load_par2_files(std::slice::from_ref(pp))?;
                for (&sid, p_set) in &p_sets {
                    sources_by_set
                        .entry(sid)
                        .or_default()
                        .push(Par2SourceFileInfo {
                            path: pp.clone(),
                            has_metadata: p_set.slice_size > 0 || !p_set.files.is_empty(),
                            has_recovery_slices: !p_set.recovery_slices.is_empty(),
                        });
                }
                merge_par2_sets(&mut merged, p_sets);
            }
            merged
        };
        let primary_set_ids: HashSet<[u8; 16]> = sets.keys().copied().collect();
        let mut heuristic_sources_by_set: HashMap<[u8; 16], Vec<PathBuf>> = HashMap::new();
        for hp in &heuristic_par2_paths {
            let h_sets = load_par2_files(std::slice::from_ref(hp))?;
            for (&sid, h_set) in &h_sets {
                heuristic_sources_by_set
                    .entry(sid)
                    .or_default()
                    .push(hp.clone());
                if has_any_non_par2_ext {
                    sources_by_set
                        .entry(sid)
                        .or_default()
                        .push(Par2SourceFileInfo {
                            path: hp.clone(),
                            has_metadata: h_set.slice_size > 0 || !h_set.files.is_empty(),
                            has_recovery_slices: !h_set.recovery_slices.is_empty(),
                        });
                }
            }
            merge_par2_sets(&mut sets, h_sets);
        }
        Ok::<_, NzbError>(LoadedPar2Sets {
            sets,
            primary_set_ids,
            heuristic_sources_by_set,
            sources_by_set,
        })
    })
    .await
    .map_err(|je| NzbError::Par2(format!("PAR2 loader worker panicked: {je}")))?
}

/// Remove file-backed recovery slices pointing to a path already claimed as a protected target
/// file or no longer present on disk (e.g., an obfuscated container renamed by an outer PAR2 set).
fn prune_stale_recovery_slices(
    set: &mut Par2Set,
    claimed_protected_paths: &HashSet<PathBuf>,
) -> usize {
    let before = set.recovery_slices.len();
    set.recovery_slices.retain(|_, data| match data {
        Par2RecoverySliceData::Inline(_) => true,
        Par2RecoverySliceData::File { path, .. } => {
            !claimed_protected_paths.contains(path) && path.is_file()
        }
    });
    before - set.recovery_slices.len()
}

/// Record every on-disk source path and canonical target path claimed by `vrep` / `rrep` so later
/// heuristic-only PAR2 sets and Step 3 publish never treat a protected target file as a PAR2 file.
fn record_claimed_protected_paths(
    work_dir: &Path,
    vrep: &Par2VerifyReport,
    rrep: Option<&Par2RepairReport>,
    claimed: &mut HashSet<PathBuf>,
) {
    for f in &vrep.files {
        let matched_on_disk = f.valid_slices > 0 || f.present || f.matched_source_path.is_some();
        if let Some(ref src) = f.matched_source_path {
            claimed.insert(src.clone());
        }
        if !f.unsafe_path {
            if let Ok(target_path) = safe_par2_target_path(work_dir, &f.filename) {
                if matched_on_disk || target_path.is_file() {
                    claimed.insert(target_path);
                }
            }
        }
    }
    if let Some(rep) = rrep {
        for repaired_name in &rep.repaired_files {
            if let Ok(target_path) = safe_par2_target_path(work_dir, repaired_name) {
                claimed.insert(target_path);
            }
        }
    }
}

/// Return normalized lowercase target filenames declared by two or more distinct PAR2 sets in
/// `sets`, so per-set disambiguation protects colliding canonical paths on disk.
fn collect_colliding_par2_targets(
    work_dir: &Path,
    sets: &HashMap<[u8; 16], Par2Set>,
) -> HashSet<String> {
    let mut counts: HashMap<String, usize> = HashMap::new();
    for set in sets.values() {
        let mut seen_in_set: HashSet<String> = HashSet::new();
        for fid in &set.recovery_file_ids {
            if let Some(desc) = set.files.get(fid) {
                let norm = safe_par2_target_path(work_dir, &desc.filename)
                    .ok()
                    .and_then(|p| path_rel_forward_slash(work_dir, &p))
                    .unwrap_or_else(|| desc.filename.replace('\\', "/"))
                    .to_lowercase();
                if seen_in_set.insert(norm.clone()) {
                    *counts.entry(norm).or_insert(0) += 1;
                }
            }
        }
    }
    counts
        .into_iter()
        .filter_map(|(name, cnt)| (cnt >= 2).then_some(name))
        .collect()
}

/// Build the per-set Phase 1 canonical ownership map for a multi-set batch.
///
/// Only files present on disk with at least one valid slice (`par2_report_owned_paths`) qualify.
/// When multiple sets declare the same colliding canonical path and more than one reports valid
/// slices (e.g. an accidental shared zero slice), ownership is granted solely to the set with the
/// strongest Phase 1 match `(intact, valid_bytes, valid_slices)` so a weaker set never excludes
/// the true owner's canonical file.
fn resolve_multi_set_owned_paths(
    work_dir: &Path,
    prepared_sets: &[([u8; 16], Par2Set, Par2VerifyReport, u64)],
) -> HashMap<[u8; 16], Vec<PathBuf>> {
    struct OwnedPathClaim {
        sid: [u8; 16],
        path: PathBuf,
        score: (bool, u64, usize),
    }

    let mut best_by_norm_path: HashMap<String, OwnedPathClaim> = HashMap::new();
    for (sid, set, vrep, _) in prepared_sets {
        let eligible: HashSet<PathBuf> = par2_report_owned_paths(work_dir, vrep)
            .into_iter()
            .collect();
        if eligible.is_empty() {
            continue;
        }
        for st in &vrep.files {
            if st.unsafe_path || !st.present || st.valid_slices == 0 {
                continue;
            }
            let Ok(path) = safe_par2_target_path(work_dir, &st.filename) else {
                continue;
            };
            if !eligible.contains(&path) {
                continue;
            }
            let norm_key = path_rel_forward_slash(work_dir, &path)
                .unwrap_or_else(|| path.to_string_lossy().replace('\\', "/"))
                .to_lowercase();
            let is_intact = st.damaged_slices.is_empty() && st.valid_slices == st.total_slices;
            let valid_bytes = (st.valid_slices as u64).saturating_mul(set.slice_size);
            let score = (is_intact, valid_bytes, st.valid_slices);
            match best_by_norm_path.get(&norm_key) {
                Some(prev) if score <= prev.score => {}
                _ => {
                    best_by_norm_path.insert(
                        norm_key,
                        OwnedPathClaim {
                            sid: *sid,
                            path,
                            score,
                        },
                    );
                }
            }
        }
    }

    let mut owned_by_set: HashMap<[u8; 16], Vec<PathBuf>> = HashMap::new();
    for claim in best_by_norm_path.into_values() {
        owned_by_set.entry(claim.sid).or_default().push(claim.path);
    }
    owned_by_set
}

#[allow(clippy::too_many_arguments)]
fn maybe_disambiguate_par2_set(
    nzo_id: &str,
    index_file: &str,
    work_dir: &Path,
    sid: [u8; 16],
    set: &mut Par2Set,
    vrep: &mut Par2VerifyReport,
    colliding_targets_lower: &HashSet<String>,
    claimed_protected_paths: &HashSet<PathBuf>,
    owned_by_set: &HashMap<[u8; 16], Vec<PathBuf>>,
    verify_actions: &mut Vec<String>,
) {
    if !vrep.needs_repair {
        return;
    }
    let has_other_owned = owned_by_set
        .iter()
        .any(|(other_sid, paths)| *other_sid != sid && !paths.is_empty());
    if colliding_targets_lower.is_empty() && claimed_protected_paths.is_empty() && !has_other_owned
    {
        return;
    }
    let mut effective_claimed = claimed_protected_paths.clone();
    for (other_sid, paths) in owned_by_set {
        if *other_sid != sid {
            effective_claimed.extend(paths.iter().cloned());
        }
    }
    let disambiguated = disambiguate_par2_target_filenames(
        set,
        vrep,
        work_dir,
        colliding_targets_lower,
        &effective_claimed,
    );
    if !disambiguated.is_empty() {
        let pairs: Vec<String> = disambiguated
            .iter()
            .map(|(old, new)| format!("{old} -> {new}"))
            .collect();
        let set_short = &vrep.set_id[..vrep.set_id.len().min(8)];
        tracing::info!(
            component = "par2",
            nzo_id = %nzo_id,
            set_id = %set_short,
            index_file = %index_file,
            renames = %format_capped_list(&pairs, 15),
            needs_repair = vrep.needs_repair,
            "Disambiguated colliding PAR2 target filename(s)"
        );
        verify_actions.push(format!(
            "PAR2 set {set_short}: disambiguated colliding target(s): {}",
            pairs.join(", ")
        ));
    }
}

fn should_skip_heuristic_set(
    sid: &[u8; 16],
    heuristic_sources_by_set: &HashMap<[u8; 16], Vec<PathBuf>>,
    claimed_protected_paths: &HashSet<PathBuf>,
) -> Option<Vec<String>> {
    let sources = heuristic_sources_by_set.get(sid)?;
    if sources.is_empty()
        || !sources
            .iter()
            .all(|p| claimed_protected_paths.contains(p) || !p.is_file())
    {
        return None;
    }
    Some(
        sources
            .iter()
            .map(|p| {
                p.file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| p.display().to_string())
            })
            .collect(),
    )
}

pub(super) struct Par2SetVerifySummary {
    pub protected_files: usize,
    pub intact_files: usize,
    pub renamed_files: usize,
    pub damaged_files: usize,
    pub missing_files: usize,
    pub quick_check_ignored_files: usize,
    pub streaming_hit_files: usize,
    pub abnormal_details: Vec<String>,
    pub has_unignored_damage_or_missing: bool,
}

pub(super) fn summarize_par2_verify(
    set: &Par2Set,
    vrep: &Par2VerifyReport,
    base_dir: &Path,
    ignore_exts: &[String],
) -> Par2SetVerifySummary {
    let expected_len_by_name: HashMap<&str, u64> = set
        .files
        .values()
        .map(|d| (d.filename.as_str(), d.length))
        .collect();
    let mut summary = Par2SetVerifySummary {
        protected_files: vrep.files.len(),
        intact_files: 0,
        renamed_files: 0,
        damaged_files: 0,
        missing_files: 0,
        quick_check_ignored_files: 0,
        streaming_hit_files: 0,
        abnormal_details: Vec::new(),
        has_unignored_damage_or_missing: false,
    };
    for f in &vrep.files {
        if f.ignored {
            summary.quick_check_ignored_files += 1;
        }
        if f.verified_without_reread {
            summary.streaming_hit_files += 1;
        }
        let expected_bytes = expected_len_by_name
            .get(f.filename.as_str())
            .copied()
            .unwrap_or(0);
        let canonical_path = safe_par2_target_path(base_dir, &f.filename).ok();
        let actual_path = f
            .matched_source_path
            .as_deref()
            .or(canonical_path.as_deref());
        let actual_bytes = actual_path
            .and_then(|p| std::fs::metadata(p).ok())
            .map(|m| m.len())
            .unwrap_or(0);
        let is_missing = !f.present && f.matched_source_path.is_none();
        let dmg_slices = if is_missing {
            f.total_slices
        } else {
            f.damaged_slices
                .len()
                .max(f.total_slices.saturating_sub(f.valid_slices))
        };
        let is_damaged = !is_missing && (dmg_slices > 0 || f.unsafe_path);
        let is_renamed = !is_missing
            && !is_damaged
            && (f.needs_reconstruction
                || f.matched_source_path
                    .as_ref()
                    .is_some_and(|src| canonical_path.as_ref().is_some_and(|c| src != c)));
        let ext_ignored = f.ignored || is_quick_check_ignored_file(&f.filename, ignore_exts);

        if is_missing {
            summary.missing_files += 1;
            if !f.ignored {
                summary.has_unignored_damage_or_missing = true;
            }
            summary.abnormal_details.push(format!(
                "{}(status=missing,actual_bytes=0,expected_bytes={},damaged_slices={}/{},ext_ignored={})",
                f.filename, expected_bytes, dmg_slices, f.total_slices, ext_ignored
            ));
        } else if is_damaged {
            summary.damaged_files += 1;
            if !f.ignored {
                summary.has_unignored_damage_or_missing = true;
            }
            summary.abnormal_details.push(format!(
                "{}(status=damaged,actual_bytes={},expected_bytes={},damaged_slices={}/{},ext_ignored={})",
                f.filename, actual_bytes, expected_bytes, dmg_slices, f.total_slices, ext_ignored
            ));
        } else if is_renamed {
            summary.renamed_files += 1;
            let from_name = f
                .matched_source_path
                .as_ref()
                .and_then(|p| p.file_name())
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "?".to_string());
            summary.abnormal_details.push(format!(
                "{}(status=renamed,from={},actual_bytes={},expected_bytes={},damaged_slices=0/{},ext_ignored={})",
                f.filename, from_name, actual_bytes, expected_bytes, f.total_slices, ext_ignored
            ));
        } else {
            summary.intact_files += 1;
        }
    }
    summary
}

#[allow(clippy::too_many_arguments)]
pub(super) fn log_par2_set_verification(
    nzo_id: &str,
    scope: &str,
    index_file: &str,
    set: &Par2Set,
    vrep: &Par2VerifyReport,
    base_dir: &Path,
    ignore_exts: &[String],
    elapsed_ms: u64,
) {
    let summary = summarize_par2_verify(set, vrep, base_dir, ignore_exts);
    let set_short = &vrep.set_id[..vrep.set_id.len().min(8)];
    tracing::info!(
        component = "par2",
        nzo_id = %nzo_id,
        scope,
        set_id = %set_short,
        index_file = %index_file,
        protected_files = summary.protected_files,
        intact_files = summary.intact_files,
        renamed_files = summary.renamed_files,
        damaged_files = summary.damaged_files,
        missing_files = summary.missing_files,
        needed_slices = vrep.missing_or_damaged_slices,
        available_slices = vrep.available_recovery_slices,
        quick_check_ignored_files = summary.quick_check_ignored_files,
        streaming_hit_files = summary.streaming_hit_files,
        disk_reread_bytes = vrep.disk_reread_bytes,
        needs_repair = vrep.needs_repair,
        repairable = vrep.repairable,
        elapsed_ms,
        "PAR2 set verified"
    );
    if !summary.abnormal_details.is_empty() {
        let files_fmt = format_capped_list(&summary.abnormal_details, 15);
        if summary.has_unignored_damage_or_missing {
            tracing::warn!(
                component = "par2",
                nzo_id = %nzo_id,
                scope,
                set_id = %set_short,
                index_file = %index_file,
                files = %files_fmt,
                "PAR2 set has missing or damaged files"
            );
        } else {
            tracing::info!(
                component = "par2",
                nzo_id = %nzo_id,
                scope,
                set_id = %set_short,
                index_file = %index_file,
                files = %files_fmt,
                "PAR2 set has renamed or ignored companion files"
            );
        }
    }
}

pub(super) fn log_quick_check_ext_ignore_not_applied(
    nzo_id: &str,
    scope: &str,
    vrep: &Par2VerifyReport,
    ignore_exts: &[String],
) {
    if !vrep.needs_repair || ignore_exts.is_empty() {
        return;
    }
    let mut ignored_cands = Vec::new();
    let mut blocking_files = Vec::new();
    for f in &vrep.files {
        let missing_or_damaged =
            !f.damaged_slices.is_empty() || (!f.present && f.matched_source_path.is_none());
        if !missing_or_damaged {
            continue;
        }
        if is_quick_check_ignored_file(&f.filename, ignore_exts) {
            ignored_cands.push(f.filename.clone());
        } else {
            blocking_files.push(f.filename.clone());
        }
    }
    if !ignored_cands.is_empty() {
        let set_short = &vrep.set_id[..vrep.set_id.len().min(8)];
        tracing::debug!(
            component = "par2",
            nzo_id = %nzo_id,
            scope,
            set_id = %set_short,
            ignored_candidates = %format_capped_list(&ignored_cands, 15),
            blocking_files = %format_capped_list(&blocking_files, 15),
            "PAR2 quick_check_ext_ignore not skipped because non-ignored files are also missing or damaged"
        );
    }
}

/// Summarize password candidate sources WITHOUT ever logging plaintext passwords.
fn summarize_password_sources(passwords: &[PasswordCandidate]) -> String {
    if passwords.is_empty() {
        return "none".to_string();
    }
    let mut out: Vec<String> = Vec::new();
    let mut pw_file_count = 0usize;
    for cand in passwords {
        if cand.source.starts_with("password_file:") {
            pw_file_count += 1;
        } else if !out.iter().any(|s| s == &cand.source) {
            out.push(cand.source.clone());
        }
    }
    if pw_file_count > 0 {
        out.push(format!("password_file({pw_file_count})"));
    }
    out.join(",")
}

/// Load the NZB `<meta type="password">` value for `job`, checking the stored NZB XML in SQLite
/// first and falling back to `__nzbrush_job.nzb` in `job.work_dir`.
pub(crate) fn load_job_nzb_meta_password(store: &StateStore, job: &JobRecord) -> Option<String> {
    if let Ok(Some(xml)) = store.get_job_nzb_xml(&job.nzo_id) {
        if let Some(pw) = nzbrush_core::nzb::extract_nzb_meta_password(&xml) {
            return Some(pw);
        }
    }
    if let Ok(xml) = std::fs::read_to_string(job.work_dir.join("__nzbrush_job.nzb")) {
        return nzbrush_core::nzb::extract_nzb_meta_password(&xml);
    }
    None
}

fn archive_format_label(fmt: Option<ArchiveFormat>) -> &'static str {
    match fmt {
        Some(ArchiveFormat::Rar4) => "RAR4",
        Some(ArchiveFormat::Rar5) => "RAR5",
        Some(ArchiveFormat::SevenZ) => "7Z",
        Some(ArchiveFormat::Zip) => "ZIP",
        Some(ArchiveFormat::Tar) => "TAR",
        Some(ArchiveFormat::TarGz) => "TAR.GZ",
        Some(ArchiveFormat::TarBz2) => "TAR.BZ2",
        None => "UNKNOWN",
    }
}

fn summarize_archive_sets(entrypoints: &[PathBuf], all_files: &[PathBuf]) -> String {
    const LIMIT: usize = 15;
    let mut parts: Vec<String> = Vec::with_capacity(entrypoints.len().min(LIMIT) + 1);
    for ep in entrypoints.iter().take(LIMIT) {
        let fmt = detect_archive_format(ep);
        let fmt_label = archive_format_label(fmt);
        let fname = ep
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| ep.display().to_string());
        let (vols, bytes) = match fmt {
            Some(ArchiveFormat::Rar4 | ArchiveFormat::Rar5) => {
                if let Some(first) = parse_rar_volume_name(&fname) {
                    let parent = ep.parent();
                    let mut count = 0usize;
                    let mut total_b = 0u64;
                    for f in all_files {
                        if f.parent() != parent {
                            continue;
                        }
                        let cname = f
                            .file_name()
                            .map(|s| s.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        if let Some(cand) = parse_rar_volume_name(&cname) {
                            if cand.scheme == first.scheme
                                && cand.stem.eq_ignore_ascii_case(first.stem)
                            {
                                count += 1;
                                total_b = total_b.saturating_add(
                                    std::fs::metadata(f).map(|m| m.len()).unwrap_or(0),
                                );
                            }
                        }
                    }
                    if count > 0 {
                        (count, total_b)
                    } else {
                        (1, std::fs::metadata(ep).map(|m| m.len()).unwrap_or(0))
                    }
                } else {
                    (1, std::fs::metadata(ep).map(|m| m.len()).unwrap_or(0))
                }
            }
            Some(ArchiveFormat::SevenZ) => {
                if let Some(first) = parse_7z_volume_path(ep) {
                    let parent = ep.parent();
                    let mut count = 0usize;
                    let mut total_b = 0u64;
                    for f in all_files {
                        if f.parent() != parent {
                            continue;
                        }
                        if let Some(cand) = parse_7z_volume_path(f) {
                            if cand.stem.eq_ignore_ascii_case(first.stem) {
                                count += 1;
                                total_b = total_b.saturating_add(
                                    std::fs::metadata(f).map(|m| m.len()).unwrap_or(0),
                                );
                            }
                        }
                    }
                    if count > 0 {
                        (count, total_b)
                    } else {
                        (1, std::fs::metadata(ep).map(|m| m.len()).unwrap_or(0))
                    }
                } else {
                    (1, std::fs::metadata(ep).map(|m| m.len()).unwrap_or(0))
                }
            }
            _ => (1, std::fs::metadata(ep).map(|m| m.len()).unwrap_or(0)),
        };
        parts.push(format!("{fmt_label}:{fname}(vols={vols},bytes={bytes})"));
    }
    if entrypoints.len() > LIMIT {
        parts.push(format!("(+{} more)", entrypoints.len() - LIMIT));
    }
    format!("[{}]", parts.join(", "))
}

fn is_sample_like_path(path: &Path) -> bool {
    let lower = path
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let in_sample_dir = path.components().any(|c| {
        c.as_os_str()
            .to_string_lossy()
            .eq_ignore_ascii_case("sample")
    });
    in_sample_dir
        || lower.contains("sample.")
        || lower.ends_with("-sample.mkv")
        || lower.ends_with(".sample")
}

fn first_non_empty_line_capped(text: &str, max_chars: usize) -> String {
    let line = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("");
    let mut out: String = line.chars().take(max_chars).collect();
    if line.chars().count() > max_chars {
        out.push_str("...");
    }
    out
}

fn path_rel_forward_slash(root: &Path, path: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    let rel_str = rel.to_string_lossy().replace('\\', "/");
    (!rel_str.is_empty()).then_some(rel_str)
}

fn paths_refer_to_same_file(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match (std::fs::metadata(a), std::fs::metadata(b)) {
            (Ok(ma), Ok(mb)) => ma.dev() == mb.dev() && ma.ino() == mb.ino(),
            _ => false,
        }
    }
    #[cfg(not(unix))]
    {
        match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
            (Ok(ca), Ok(cb)) => ca == cb,
            _ => a
                .to_string_lossy()
                .eq_ignore_ascii_case(&b.to_string_lossy()),
        }
    }
}

fn sync_par2_renamed_job_files(
    store: &Arc<StateStore>,
    nzo_id: &str,
    work_dir: &Path,
    vrep: &Par2VerifyReport,
) {
    let mut synced_renames: Vec<String> = Vec::new();
    for f in &vrep.files {
        if f.unsafe_path {
            continue;
        }
        let Some(ref src_path) = f.matched_source_path else {
            continue;
        };
        let Ok(target_path) = safe_par2_target_path(work_dir, &f.filename) else {
            continue;
        };
        if *src_path == target_path || !target_path.is_file() {
            continue;
        }
        let (Some(old_rel), Some(new_rel)) = (
            path_rel_forward_slash(work_dir, src_path),
            path_rel_forward_slash(work_dir, &target_path),
        ) else {
            continue;
        };
        if old_rel == new_rel {
            continue;
        }
        if src_path.exists() && !paths_refer_to_same_file(src_path, &target_path) {
            continue;
        }
        if store.rename_job_file(nzo_id, &old_rel, &new_rel).is_ok() {
            synced_renames.push(format!("{old_rel}->{new_rel}"));
        }
    }
    if !synced_renames.is_empty() {
        tracing::debug!(
            component = "postproc",
            nzo_id = %nzo_id,
            count = synced_renames.len(),
            renames = %format_capped_list(&synced_renames, 15),
            "Synced PAR2 renamed job files"
        );
    }
}

fn normalize_lexical_path(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else if !matches!(
                    out.components().next_back(),
                    Some(Component::RootDir | Component::Prefix(_))
                ) {
                    out.push(comp.as_os_str());
                }
            }
            Component::Prefix(_) | Component::RootDir | Component::Normal(_) => {
                out.push(comp.as_os_str());
            }
        }
    }
    out
}

#[cfg(any(target_os = "macos", test))]
fn swap_first_ascii_case(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    let mut swapped = false;
    for c in s.chars() {
        if !swapped && c.is_ascii_alphabetic() {
            out.push(if c.is_ascii_lowercase() {
                c.to_ascii_uppercase()
            } else {
                c.to_ascii_lowercase()
            });
            swapped = true;
        } else {
            out.push(c);
        }
    }
    swapped.then_some(out)
}

/// Detect whether the filesystem hosting `dir` is case-insensitive without performing any writes.
///
/// - Windows: always `true`.
/// - macOS: probes an ASCII-alphabetic component on the exact same mount (`dev`) using `stat`
///   (`paths_refer_to_same_file`) so case-sensitive APFS volumes never fold distinct filenames.
///   Falls back to `false` (strict exact-case matching) whenever probing is inconclusive.
/// - Linux and other Unix platforms: `false`.
pub(super) fn dir_is_case_insensitive(dir: &Path) -> bool {
    #[cfg(windows)]
    {
        let _ = dir;
        true
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::MetadataExt;

        let Some(existing) = nearest_existing_ancestor(dir) else {
            return false;
        };
        let Ok(probe_dir) = std::fs::canonicalize(&existing) else {
            return false;
        };
        let Ok(base_meta) = std::fs::metadata(&probe_dir) else {
            return false;
        };
        let base_dev = base_meta.dev();

        // Walk up ancestors strictly within the same mount (`parent.dev() == base_dev`) so we
        // never probe a mount-point entry hosted on a different parent filesystem.
        let mut cur = probe_dir.as_path();
        while let Some(parent) = cur.parent() {
            let Ok(parent_meta) = std::fs::metadata(parent) else {
                break;
            };
            if parent_meta.dev() != base_dev {
                break;
            }
            if let Some(alt_name) = cur
                .file_name()
                .and_then(|s| s.to_str())
                .and_then(swap_first_ascii_case)
            {
                let swapped = parent.join(alt_name);
                return paths_refer_to_same_file(cur, &swapped);
            }
            cur = parent;
        }

        // If `probe_dir` is a mount root (or has only non-alphabetic components above it on this
        // mount), inspect an existing directory or single-link file directly inside `probe_dir`.
        if let Ok(entries) = std::fs::read_dir(&probe_dir) {
            for entry in entries.flatten().take(32) {
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() {
                    continue;
                }
                let entry_path = entry.path();
                let Ok(meta) = std::fs::metadata(&entry_path) else {
                    continue;
                };
                if meta.dev() != base_dev || (!ft.is_dir() && meta.nlink() != 1) {
                    continue;
                }
                if let Some(alt_name) = entry.file_name().to_str().and_then(swap_first_ascii_case) {
                    let swapped = probe_dir.join(alt_name);
                    return paths_refer_to_same_file(&entry_path, &swapped);
                }
            }
        }

        false
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let _ = dir;
        false
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum LogicalComp {
    Exact(std::ffi::OsString),
    Folded(String),
}

fn path_to_logical_comps(path: &Path, case_insensitive: bool) -> Vec<LogicalComp> {
    path.components()
        .filter_map(|c| match c {
            std::path::Component::CurDir => None,
            other => {
                if case_insensitive {
                    Some(LogicalComp::Folded(
                        other.as_os_str().to_string_lossy().to_lowercase(),
                    ))
                } else {
                    Some(LogicalComp::Exact(other.as_os_str().to_os_string()))
                }
            }
        })
        .collect()
}

fn strip_logical_prefix(comps: &[LogicalComp], prefix: &[LogicalComp]) -> Option<Vec<LogicalComp>> {
    if !prefix.is_empty() && comps.len() >= prefix.len() && comps[..prefix.len()] == *prefix {
        Some(comps[prefix.len()..].to_vec())
    } else {
        None
    }
}

fn resolve_existing_ancestor_path(clean_p: &Path) -> Option<PathBuf> {
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = clean_p;
    loop {
        if let Ok(canon) = std::fs::canonicalize(cur) {
            let mut resolved = canon;
            for part in tail.into_iter().rev() {
                resolved.push(part);
            }
            return Some(resolved);
        }
        let name = cur.file_name()?;
        tail.push(name.to_os_string());
        cur = cur.parent()?;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum LogicalPathKey {
    InWorkDir(Vec<LogicalComp>),
    External(Vec<LogicalComp>),
}

impl LogicalPathKey {
    fn starts_with(&self, dir: &Self) -> bool {
        match (self, dir) {
            (Self::InWorkDir(p), Self::InWorkDir(d)) => p.len() >= d.len() && p[..d.len()] == d[..],
            (Self::External(p), Self::External(d)) => {
                !d.is_empty() && p.len() >= d.len() && p[..d.len()] == d[..]
            }
            _ => false,
        }
    }
}

pub(super) struct WorkDirPathNormalizer {
    clean_work: PathBuf,
    work_comps: Vec<LogicalComp>,
    canon_work_comps: Option<Vec<LogicalComp>>,
    case_insensitive: bool,
}

impl WorkDirPathNormalizer {
    pub(super) fn new(work_dir: &Path) -> Self {
        Self::with_case_sensitivity(work_dir, dir_is_case_insensitive(work_dir))
    }

    pub(super) fn with_case_sensitivity(work_dir: &Path, case_insensitive: bool) -> Self {
        let clean_work = normalize_lexical_path(work_dir);
        let work_comps = path_to_logical_comps(&clean_work, case_insensitive);
        let canon_work_comps = std::fs::canonicalize(&clean_work)
            .ok()
            .map(|p| path_to_logical_comps(&normalize_lexical_path(&p), case_insensitive));
        Self {
            clean_work,
            work_comps,
            canon_work_comps,
            case_insensitive,
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn is_case_insensitive(&self) -> bool {
        self.case_insensitive
    }

    pub(super) fn key(&self, path: &Path) -> LogicalPathKey {
        let joined = if path.is_relative() {
            self.clean_work.join(path)
        } else {
            path.to_path_buf()
        };
        let clean_p = normalize_lexical_path(&joined);
        let p_comps = path_to_logical_comps(&clean_p, self.case_insensitive);

        if let Some(rel) = strip_logical_prefix(&p_comps, &self.work_comps) {
            return LogicalPathKey::InWorkDir(rel);
        }
        if let Some(ref cw_comps) = self.canon_work_comps {
            if let Some(rel) = strip_logical_prefix(&p_comps, cw_comps) {
                return LogicalPathKey::InWorkDir(rel);
            }
        }
        if let Some(resolved) = resolve_existing_ancestor_path(&clean_p) {
            let resolved_comps =
                path_to_logical_comps(&normalize_lexical_path(&resolved), self.case_insensitive);
            if let Some(ref cw_comps) = self.canon_work_comps {
                if let Some(rel) = strip_logical_prefix(&resolved_comps, cw_comps) {
                    return LogicalPathKey::InWorkDir(rel);
                }
            }
            if let Some(rel) = strip_logical_prefix(&resolved_comps, &self.work_comps) {
                return LogicalPathKey::InWorkDir(rel);
            }
            return LogicalPathKey::External(resolved_comps);
        }
        LogicalPathKey::External(p_comps)
    }
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    let la = normalize_lexical_path(a);
    let lb = normalize_lexical_path(b);
    if la == lb || la.starts_with(&lb) || lb.starts_with(&la) {
        return true;
    }
    if let (Ok(ca), Ok(cb)) = (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        if ca == cb || ca.starts_with(&cb) || cb.starts_with(&ca) {
            return true;
        }
    }
    false
}

/// Probe and prepare a hidden unpack staging directory directly on `target_base` when the job's
/// publish destination resides on a different filesystem from `job.work_dir` (or when cross-FS
/// staging is simulated via `FaultInjector::simulate_different_target_fs`).
///
/// Returns `Some(remote_unpack_dir)` only when all security, non-overlap, cross-FS, and
/// writability checks succeed; returns `None` to fall back cleanly to local `work_dir/_UNPACK_`.
fn apply_nested_par2_mutations(
    expected_extracted_files: &mut Vec<PathBuf>,
    mutations: NestedPar2Mutations,
) {
    if !mutations.removed_paths.is_empty() {
        let mut removed_set: HashSet<PathBuf> = HashSet::new();
        for p in mutations.removed_paths {
            insert_normalized_path(&mut removed_set, p);
        }
        expected_extracted_files.retain(|p| !path_matches_path_set(&removed_set, p));
    }
    for p in mutations.added_paths {
        if !expected_extracted_files.iter().any(|e| e == &p) {
            expected_extracted_files.push(p);
        }
    }
}

fn try_prepare_target_fs_unpack_staging(
    cfg: &Config,
    job: &JobRecord,
    faults: &FaultInjector,
) -> Option<PathBuf> {
    if faults.force_cross_device_copy.load(Ordering::SeqCst) {
        return None;
    }
    let (target_base, _omit_subdir) = resolve_job_target_dir(cfg, &job.category);
    if assert_within_allowed_roots(&target_base, &cfg.effective_root_dirs()).is_err() {
        return None;
    }
    if paths_overlap(&job.work_dir, &target_base) {
        return None;
    }

    let simulate_cross_fs = faults.simulate_different_target_fs.load(Ordering::SeqCst);
    if !simulate_cross_fs {
        let ancestor = nearest_existing_ancestor(&target_base)?;
        if !paths_on_different_filesystems(&job.work_dir, &ancestor) {
            return None;
        }
    }

    if let Err(e) = std::fs::create_dir_all(&target_base) {
        tracing::warn!(
            component = "unpack",
            nzo_id = %job.nzo_id,
            error = %sanitize_error_paths_for_config(&e.to_string(), cfg),
            "Target directory unavailable for cross-FS unpack staging; falling back to local staging"
        );
        return None;
    }

    // Re-check canonical overlap and exact target_base device ID after ensuring target_base exists.
    if paths_overlap(&job.work_dir, &target_base) {
        return None;
    }
    if !simulate_cross_fs && !paths_on_different_filesystems(&job.work_dir, &target_base) {
        return None;
    }

    let remote_unpack = target_base.join(format!(
        ".nzbrush_unpack_{}",
        nzbrush_core::nzb::sanitize_filename(&job.nzo_id)
    ));
    if remote_unpack.exists() {
        if let Err(e) = std::fs::remove_dir_all(&remote_unpack) {
            tracing::warn!(
                component = "unpack",
                nzo_id = %job.nzo_id,
                error = %sanitize_error_paths_for_config(&e.to_string(), cfg),
                "Failed to remove stale target-FS unpack staging dir; falling back to local staging"
            );
            return None;
        }
    }
    if let Err(e) = std::fs::create_dir_all(&remote_unpack) {
        tracing::warn!(
            component = "unpack",
            nzo_id = %job.nzo_id,
            error = %sanitize_error_paths_for_config(&e.to_string(), cfg),
            "Failed to create target-FS unpack staging dir; falling back to local staging"
        );
        return None;
    }

    // Probe file creation+removal inside `remote_unpack` to detect read-only mounts or ACLs early.
    let probe = remote_unpack.join(".nzbrush_probe");
    let probe_res = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
        .map(drop);
    if let Err(e) = probe_res {
        let _ = std::fs::remove_dir_all(&remote_unpack);
        tracing::warn!(
            component = "unpack",
            nzo_id = %job.nzo_id,
            error = %sanitize_error_paths_for_config(&e.to_string(), cfg),
            "Target-FS unpack staging dir is not writable; falling back to local staging"
        );
        return None;
    }
    let _ = std::fs::remove_file(&probe);

    Some(remote_unpack)
}

fn try_prepare_target_fs_publish_staging(cfg: &Config, job: &JobRecord) -> Option<PathBuf> {
    let (target_base, _omit_subdir) = resolve_job_target_dir(cfg, &job.category);
    if assert_within_allowed_roots(&target_base, &cfg.effective_root_dirs()).is_err() {
        return None;
    }
    if paths_overlap(&job.work_dir, &target_base) {
        return None;
    }
    let remote_publish = target_base.join(format!(
        ".nzbrush_publish_{}",
        nzbrush_core::nzb::sanitize_filename(&job.nzo_id)
    ));
    if remote_publish.exists() {
        if let Err(e) = std::fs::remove_dir_all(&remote_publish) {
            tracing::warn!(
                component = "postproc",
                nzo_id = %job.nzo_id,
                error = %sanitize_error_paths_for_config(&e.to_string(), cfg),
                "Failed to remove stale target-FS publish staging dir; falling back to local staging"
            );
            return None;
        }
    }
    if let Err(e) = std::fs::create_dir_all(&remote_publish) {
        tracing::warn!(
            component = "postproc",
            nzo_id = %job.nzo_id,
            error = %sanitize_error_paths_for_config(&e.to_string(), cfg),
            "Failed to create target-FS publish staging dir; falling back to local staging"
        );
        return None;
    }
    Some(remote_publish)
}

/// Compare two paths logically relative to `work_dir` even when one or both paths no longer
/// exist on disk (e.g. a pre-rename obfuscated source volume after atomic `fs::rename`).
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn logical_path_eq(work_dir: &Path, a: &Path, b: &Path) -> bool {
    let norm = WorkDirPathNormalizer::new(work_dir);
    norm.key(a) == norm.key(b)
}

/// Returns `true` if `path` looks like an archive or split archive volume by magic bytes OR
/// filename extension (including `.rar`, `.partN.rar`, `.r00`..`.z99`, `.zip`, `.7z`, `.7z.NNN`,
/// `.tar`, `.gz`, `.tgz`, `.bz2`, `.tbz2`, `.xz`, `.txz`, and `.001`..`.999`).
pub(super) fn is_archive_or_volume_path(path: &Path) -> bool {
    if detect_archive_format(path).is_some() || parse_7z_volume_path(path).is_some() {
        return true;
    }
    let Some(leaf) = path.file_name().map(|s| s.to_string_lossy()) else {
        return false;
    };
    let lower = leaf.to_ascii_lowercase();
    let check_name = |name: &str| -> bool {
        if parse_rar_volume_name(name).is_some() {
            return true;
        }
        let Some((_, ext)) = name.rsplit_once('.') else {
            return false;
        };
        if matches!(
            ext,
            "rar" | "zip" | "7z" | "tar" | "gz" | "tgz" | "bz2" | "tbz2" | "xz" | "txz"
        ) {
            return true;
        }
        let ext_bytes = ext.as_bytes();
        // Split archive volumes `.r00`..`.z99` (covers `.r00`..`.r99`, `.s00`..`.s99`, `.z01`..`.z99`).
        if ext_bytes.len() == 3
            && (b'r'..=b'z').contains(&ext_bytes[0])
            && ext_bytes[1].is_ascii_digit()
            && ext_bytes[2].is_ascii_digit()
        {
            return true;
        }
        // Numeric split volumes `.001`..`.999`.
        if ext_bytes.len() == 3
            && ext_bytes.iter().all(|b| b.is_ascii_digit())
            && ext.parse::<u32>().is_ok_and(|n| n >= 1)
        {
            return true;
        }
        false
    };
    if check_name(&lower) {
        return true;
    }
    if let Some((base, _)) = strip_dedup_numeric_suffix(&lower) {
        if check_name(&base) {
            return true;
        }
    }
    false
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum DirectUnpackReuseDecision {
    Reuse {
        remapped_sources: Vec<PathBuf>,
        renamed_volumes: usize,
    },
    Fallback {
        reason: &'static str,
    },
}

/// Determine whether a completed Direct Unpack report can be safely reused, including after pure
/// zero-copy PAR2 atomic renames (`repaired_slices == 0`, `all_zero_copy_renames == true`,
/// `verified_after_repair == true`).
pub(super) fn evaluate_direct_unpack_reuse(
    work_dir: &Path,
    unpack_staging: &Path,
    du_rep: &ExtractReport,
    par2_repair_reports: &[Par2RepairReport],
    had_rar_repair: bool,
    partial_broken_pp_status: i32,
    passwords: &[PasswordCandidate],
) -> Result<DirectUnpackReuseDecision> {
    if had_rar_repair {
        return Ok(DirectUnpackReuseDecision::Fallback {
            reason: "rar_repair_occurred",
        });
    }
    if partial_broken_pp_status != 0 {
        return Ok(DirectUnpackReuseDecision::Fallback {
            reason: "par2_or_partial_failure",
        });
    }
    if par2_repair_reports.iter().any(|rrep| {
        rrep.repaired_slices > 0 || !rrep.all_zero_copy_renames || !rrep.verified_after_repair
    }) {
        return Ok(DirectUnpackReuseDecision::Fallback {
            reason: "par2_byte_repair_occurred",
        });
    }
    if !unpack_staging.is_dir()
        || du_rep.extracted_files.is_empty()
        || !du_rep.corrupt_files.is_empty()
        || du_rep.extracted_files.iter().any(|ef| !ef.is_file())
    {
        return Ok(DirectUnpackReuseDecision::Fallback {
            reason: "direct_unpack_output_missing",
        });
    }
    if du_rep.source_volumes.is_empty() {
        return Ok(DirectUnpackReuseDecision::Fallback {
            reason: "direct_unpack_sources_empty",
        });
    }

    struct NormalizedRename<'a> {
        src_key: LogicalPathKey,
        dst_key: LogicalPathKey,
        dst: &'a Path,
    }

    let norm = WorkDirPathNormalizer::new(work_dir);
    let unpack_staging_key = norm.key(unpack_staging);
    let mut ordered_renames: Vec<NormalizedRename<'_>> = Vec::new();
    for rrep in par2_repair_reports {
        for (src, dst) in &rrep.zero_copy_renames {
            let src_key = norm.key(src);
            let dst_key = norm.key(dst);
            if dst.starts_with(unpack_staging)
                || src.starts_with(unpack_staging)
                || dst_key.starts_with(&unpack_staging_key)
                || src_key.starts_with(&unpack_staging_key)
            {
                return Ok(DirectUnpackReuseDecision::Fallback {
                    reason: "rename_touched_unpack_staging",
                });
            }
            ordered_renames.push(NormalizedRename {
                src_key,
                dst_key,
                dst: dst.as_path(),
            });
        }
    }

    let mut remapped_sources: Vec<PathBuf> = Vec::with_capacity(du_rep.source_volumes.len());
    let mut remapped_entries: Vec<(LogicalPathKey, LogicalPathKey, PathBuf)> =
        Vec::with_capacity(du_rep.source_volumes.len());
    let mut renamed_volumes = 0usize;

    for orig_src in &du_rep.source_volumes {
        let orig_key = norm.key(orig_src);
        let mut cur_path = orig_src.clone();
        let mut cur_key = orig_key.clone();
        let mut was_renamed = false;

        for ren in &ordered_renames {
            if cur_key == ren.src_key {
                if ren.src_key != ren.dst_key {
                    was_renamed = true;
                }
                cur_path = ren.dst.to_path_buf();
                cur_key = ren.dst_key.clone();
            } else if cur_key == ren.dst_key && ren.src_key != ren.dst_key {
                return Ok(DirectUnpackReuseDecision::Fallback {
                    reason: "direct_unpack_source_overwritten",
                });
            }
        }

        if !cur_path.is_file() {
            return Ok(DirectUnpackReuseDecision::Fallback {
                reason: "direct_unpack_source_missing",
            });
        }

        let mut duplicate_exact_orig = false;
        for (prev_orig_key, prev_cur_key, prev_cur_path) in &remapped_entries {
            let same_remapped =
                cur_key == *prev_cur_key || paths_refer_to_same_file(&cur_path, prev_cur_path);
            if same_remapped {
                if orig_key != *prev_orig_key {
                    return Ok(DirectUnpackReuseDecision::Fallback {
                        reason: "direct_unpack_source_collision",
                    });
                }
                duplicate_exact_orig = true;
                break;
            }
        }
        if duplicate_exact_orig {
            continue;
        }

        if was_renamed {
            renamed_volumes += 1;
        }
        remapped_entries.push((orig_key, cur_key, cur_path.clone()));
        remapped_sources.push(cur_path);
    }

    if !par2_repair_reports.is_empty() {
        let post_rename_work_files = list_non_meta_files(work_dir)?;
        let post_rename_entrypoints =
            find_archive_entrypoints_with_passwords(&post_rename_work_files, passwords);
        let mut remapped_set: HashSet<PathBuf> = HashSet::with_capacity(remapped_sources.len() * 2);
        for src in &remapped_sources {
            insert_normalized_path(&mut remapped_set, src.clone());
        }

        for arch in &post_rename_entrypoints {
            if !path_matches_path_set(&remapped_set, arch) {
                return Ok(DirectUnpackReuseDecision::Fallback {
                    reason: "unextracted_archive_revealed",
                });
            }
        }

        for (idx, ren) in ordered_renames.iter().enumerate() {
            if ordered_renames[idx + 1..]
                .iter()
                .any(|later| later.src_key == ren.dst_key)
            {
                continue;
            }
            if !path_matches_path_set(&remapped_set, ren.dst) && is_archive_or_volume_path(ren.dst)
            {
                return Ok(DirectUnpackReuseDecision::Fallback {
                    reason: "renamed_archive_not_in_direct_unpack",
                });
            }
        }

        if needs_pre_unpack_rar_recovery(&post_rename_work_files, &post_rename_entrypoints) {
            return Ok(DirectUnpackReuseDecision::Fallback {
                reason: "pre_unpack_rar_recovery_needed",
            });
        }
    }

    Ok(DirectUnpackReuseDecision::Reuse {
        remapped_sources,
        renamed_volumes,
    })
}

/// Persist a durable post-processing checkpoint recording the actual on-disk files in
/// `work_dir` alongside their lengths and leading-16 KiB MD5 digests.
async fn persist_postproc_checkpoint(
    store: &Arc<StateStore>,
    nzo_id: &str,
    work_dir: &Path,
    stage: &str,
    verified_ok: bool,
    work_files: &[PathBuf],
) {
    let work_dir_owned = work_dir.to_path_buf();
    let files_owned = work_files.to_vec();
    let stage_owned = stage.to_string();
    let span = tracing::Span::current();
    let built = tokio::task::spawn_blocking(move || {
        let _enter = span.enter();
        let mut entries = Vec::with_capacity(files_owned.len());
        for path in files_owned {
            let Ok(rel) = path.strip_prefix(&work_dir_owned) else {
                continue;
            };
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            if rel_str.is_empty() {
                continue;
            }
            if let Ok((file_len, prefix_16k_md5)) = compute_file_prefix_16k_md5(&path) {
                entries.push(PostProcCheckpointFile {
                    relative_path: rel_str,
                    file_len,
                    prefix_16k_md5,
                });
            }
        }
        if entries.is_empty() {
            None
        } else {
            Some(PostProcCheckpoint {
                stage: stage_owned,
                verified_ok,
                files: entries,
            })
        }
    })
    .await
    .ok()
    .flatten();

    if let Some(cp) = built {
        if store.save_postproc_checkpoint(nzo_id, &cp).is_ok() {
            tracing::debug!(
                component = "postproc",
                nzo_id = %nzo_id,
                stage = %cp.stage,
                verified_ok = cp.verified_ok,
                files = cp.files.len(),
                "Saved post-processing checkpoint"
            );
        }
    }
}

/// Detailed post-processing execution outcome.
#[derive(Debug, Clone)]
pub enum PostProcResult {
    Completed {
        final_dir: PathBuf,
        final_files: Vec<PathBuf>,
        par2_verify: Vec<Par2VerifyReport>,
        par2_repair: Vec<Par2RepairReport>,
        used_direct_unpack: bool,
        stages: Vec<StageLogEntry>,
        script_log: Option<ScriptLogRecord>,
    },
    /// Partial/broken output was published because `keep_broken_archives` is enabled.
    /// Broken/truncated files are marked with `.broken`, `fail_message` is populated,
    /// and post-processing scripts received a non-zero failure status.
    CompletedPartial {
        final_dir: PathBuf,
        final_files: Vec<PathBuf>,
        par2_verify: Vec<Par2VerifyReport>,
        par2_repair: Vec<Par2RepairReport>,
        used_direct_unpack: bool,
        reason: String,
        stages: Vec<StageLogEntry>,
        script_log: Option<ScriptLogRecord>,
    },
    /// Job paused awaiting user action (e.g. password needed or unwanted ext pause or disk full).
    Paused {
        reason: String,
        stages: Vec<StageLogEntry>,
    },
    Failed {
        reason: String,
        stages: Vec<StageLogEntry>,
        script_log: Option<ScriptLogRecord>,
    },
}

/// Summary of an on-demand PAR2 recovery volume fetch pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Par2RecoveryFetchReport {
    /// Recovery volumes finalized completely (all segments verified and assembled).
    pub complete_volumes: usize,
    /// Recovery volumes only partially written to disk (missing/430 segments).
    pub partial_volumes: usize,
    /// Recovery volumes attempted that produced no usable bytes on disk.
    pub failed_volumes: usize,
    /// Total decoded bytes written across fetched recovery volumes.
    pub bytes_downloaded: u64,
}

impl Par2RecoveryFetchReport {
    /// Returns true if at least one complete or partial recovery volume file landed on disk.
    pub fn has_disk_volumes(&self) -> bool {
        self.complete_volumes > 0 || self.partial_volumes > 0
    }

    /// Returns total recovery volumes attempted in this pass.
    pub fn attempted_volumes(&self) -> usize {
        self.complete_volumes
            .saturating_add(self.partial_volumes)
            .saturating_add(self.failed_volumes)
    }
}

pub(crate) fn format_par2_recovery_fetch_action(
    report: &Par2RecoveryFetchReport,
    added_recovery_blocks: usize,
) -> String {
    let mut parts = vec![format!("{} complete volume(s)", report.complete_volumes)];
    if report.partial_volumes > 0 {
        parts.push(format!(
            "{} partial volume(s) on disk",
            report.partial_volumes
        ));
    }
    if report.failed_volumes > 0 {
        parts.push(format!("{} failed volume(s)", report.failed_volumes));
    }
    format!(
        "PAR2 recovery fetch: {} ({} usable recovery block(s) added)",
        parts.join(", "),
        added_recovery_blocks
    )
}

fn format_par2_bootstrap_action(report: &Par2RecoveryFetchReport) -> String {
    let mut parts = vec![format!("{} complete volume(s)", report.complete_volumes)];
    if report.partial_volumes > 0 {
        parts.push(format!(
            "{} partial volume(s) on disk",
            report.partial_volumes
        ));
    }
    if report.failed_volumes > 0 {
        parts.push(format!("{} failed volume(s)", report.failed_volumes));
    }
    format!("PAR2 missing-index bootstrap: {}", parts.join(", "))
}

/// Callback interface allowing post-processing to request extra PAR2 recovery volumes on demand.
#[allow(async_fn_in_trait)]
pub trait Par2VolumeFetcher {
    /// Fetch up to `needed_slices` worth of undownloaded PAR2 recovery volumes belonging to `target_set_id`.
    async fn fetch_recovery_volumes(
        &self,
        target_set_id: [u8; 16],
        needed_slices: usize,
    ) -> Result<Par2RecoveryFetchReport>;

    /// Fetch the smallest undownloaded `.volNN+MM.par2` recovery volume for each PAR2 stem
    /// that has no already-discovered primary PAR2 set on disk (e.g. when the base `.par2`
    /// index file was missing/corrupted on the news server or absent from the NZB).
    fn fetch_missing_index_volumes(
        &self,
        _discovered_set_ids: &HashSet<[u8; 16]>,
    ) -> impl std::future::Future<Output = Result<Par2RecoveryFetchReport>> + Send {
        async { Ok(Par2RecoveryFetchReport::default()) }
    }
}

/// Run the complete post-processing pipeline for a job.
#[allow(clippy::too_many_arguments)]
pub async fn run_post_processing<F: Par2VolumeFetcher>(
    cfg: &Config,
    store: &Arc<StateStore>,
    job: &mut JobRecord,
    primary_group: &str,
    download_time: u64,
    download_duration_ms: u64,
    bytes_tried: u64,
    streaming_par2: Option<Arc<StreamingPar2Verifier>>,
    direct_unpack_report: Option<ExtractReport>,
    indexer_header_pw: Option<&str>,
    fetcher: &F,
    faults: &FaultInjector,
    cancel: Arc<AtomicBool>,
) -> Result<PostProcResult> {
    let pp_span = tracing::error_span!("postproc", nzo_id = %job.nzo_id);
    run_post_processing_inner(
        cfg,
        store,
        job,
        primary_group,
        download_time,
        download_duration_ms,
        bytes_tried,
        streaming_par2,
        direct_unpack_report,
        indexer_header_pw,
        fetcher,
        faults,
        cancel,
    )
    .instrument(pp_span)
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_post_processing_inner<F: Par2VolumeFetcher>(
    cfg: &Config,
    store: &Arc<StateStore>,
    job: &mut JobRecord,
    primary_group: &str,
    download_time: u64,
    download_duration_ms: u64,
    bytes_tried: u64,
    streaming_par2: Option<Arc<StreamingPar2Verifier>>,
    direct_unpack_report: Option<ExtractReport>,
    indexer_header_pw: Option<&str>,
    fetcher: &F,
    faults: &FaultInjector,
    cancel: Arc<AtomicBool>,
) -> Result<PostProcResult> {
    let mut stages: Vec<StageLogEntry> = Vec::new();
    let mut par2_verify_reports = Vec::new();
    let mut par2_repair_reports = Vec::new();
    let mut verified_ok = false;
    let mut outer_rar_recovery_attempted = false;
    let mut had_rar_repair = false;
    let mut partial_broken_reasons: Vec<String> = Vec::new();
    let mut partial_broken_pp_status: i32 = 0;
    let mut broken_output_files: HashSet<PathBuf> = HashSet::new();
    let mut claimed_protected_paths: HashSet<PathBuf> = HashSet::new();
    let mut par2_covered_paths: HashSet<PathBuf> = HashSet::new();
    let mut par2_broken_covered_paths: HashSet<PathBuf> = HashSet::new();
    let mut par2_detected_paths: HashSet<PathBuf> = HashSet::new();
    let mut rar_repaired_paths: HashSet<PathBuf> = HashSet::new();
    let mut sfv_verified_siblings: HashMap<String, PathBuf> = HashMap::new();
    let mut par2_reconstructed_from_scratch_specs: Vec<(String, u64)> = Vec::new();
    let mut missing_obf_index_max_bytes: Vec<u64> = Vec::new();
    let mut any_par2_set_failed = false;
    let mut script_ctx = PostProcScriptContext {
        download_time,
        download_duration_ms,
        bytes_tried,
        ..Default::default()
    };

    // Step 1: Verification & Repair (Level >= 1)
    if job.pp_level.as_i32() >= PostProcessLevel::Repair.as_i32() {
        let mut verify_actions = Vec::new();
        let mut intact_downloaded_paths =
            collect_intact_prefix_paths(store, &job.nzo_id, &job.work_dir, true);
        let mut par2_paths = find_par2_files_with_intact(&job.work_dir, &intact_downloaded_paths)?;

        let LoadedPar2Sets {
            mut sets,
            mut primary_set_ids,
            mut heuristic_sources_by_set,
            sources_by_set: mut par2_sources_by_set,
        } = if par2_paths.is_empty() {
            LoadedPar2Sets::default()
        } else {
            load_discovered_par2_sets(par2_paths.clone()).await?
        };

        if cancel.load(Ordering::Relaxed) {
            return Err(NzbError::Cancelled);
        }

        // Bootstrap the smallest deferred `.volNN+MM.par2` volume for any PAR2 stem that has
        // no complete primary PAR2 index on disk (e.g. when the base `.par2` index file was
        // missing/430 on the server or absent from the NZB).
        let initial_discovered_set_ids: HashSet<[u8; 16]> = sets
            .iter()
            .filter(|(sid, set)| primary_set_ids.contains(*sid) && par2_set_has_complete_index(set))
            .map(|(sid, _)| *sid)
            .collect();
        let bootstrap_report = fetcher
            .fetch_missing_index_volumes(&initial_discovered_set_ids)
            .await?;
        if bootstrap_report.bytes_downloaded > 0 {
            job.bytes_downloaded = job
                .bytes_downloaded
                .saturating_add(bootstrap_report.bytes_downloaded);
            script_ctx.bytes_tried = script_ctx
                .bytes_tried
                .saturating_add(bootstrap_report.bytes_downloaded);
        }
        if bootstrap_report.attempted_volumes() > 0 {
            verify_actions.push(format_par2_bootstrap_action(&bootstrap_report));
        }
        if bootstrap_report.has_disk_volumes() {
            intact_downloaded_paths =
                collect_intact_prefix_paths(store, &job.nzo_id, &job.work_dir, true);
            par2_paths = find_par2_files_with_intact(&job.work_dir, &intact_downloaded_paths)?;
            if !par2_paths.is_empty() {
                let reloaded = load_discovered_par2_sets(par2_paths.clone()).await?;
                sets = reloaded.sets;
                primary_set_ids = reloaded.primary_set_ids;
                heuristic_sources_by_set = reloaded.heuristic_sources_by_set;
                par2_sources_by_set = reloaded.sources_by_set;
            }
        }

        for p in &par2_paths {
            insert_normalized_path(&mut par2_detected_paths, p.clone());
        }

        if !par2_paths.is_empty() {
            let par2_file_count = par2_paths.len();
            let index_file_map = map_par2_index_files(&par2_paths);

            let mut primary_set_ids_ordered: Vec<[u8; 16]> = sets
                .keys()
                .copied()
                .filter(|sid| primary_set_ids.contains(sid))
                .collect();
            primary_set_ids_ordered.sort();
            let mut heuristic_only_set_ids_ordered: Vec<[u8; 16]> = sets
                .keys()
                .copied()
                .filter(|sid| !primary_set_ids.contains(sid))
                .collect();
            heuristic_only_set_ids_ordered.sort();
            let has_heuristic_files = !heuristic_sources_by_set.is_empty();
            let total_discovered_sets =
                primary_set_ids_ordered.len() + heuristic_only_set_ids_ordered.len();
            let index_filenames: Vec<String> = primary_set_ids_ordered
                .iter()
                .chain(heuristic_only_set_ids_ordered.iter())
                .map(|sid| {
                    index_file_map.get(sid).cloned().unwrap_or_else(|| {
                        format!(
                            "{:02x}{:02x}{:02x}{:02x}.par2",
                            sid[0], sid[1], sid[2], sid[3]
                        )
                    })
                })
                .collect();
            let streaming_hits = streaming_par2
                .as_ref()
                .map(|sv| sv.streaming_verified_slices)
                .unwrap_or(0);
            tracing::info!(
                component = "par2",
                nzo_id = %job.nzo_id,
                sets = total_discovered_sets,
                primary_sets = primary_set_ids_ordered.len(),
                heuristic_only_sets = heuristic_only_set_ids_ordered.len(),
                par2_files = par2_file_count,
                index_files = %format_capped_list(&index_filenames, 15),
                streaming_hits,
                full_md5 = cfg.par2_full_md5_verify,
                "PAR2 sets discovered"
            );

            let full_md5 = cfg.par2_full_md5_verify;
            let par2_verify_threads = cfg.par2_threads;
            let mut all_sets_ok = true;
            let mut any_recovery_fetched = false;
            let mut processed_par2_set_stats: Vec<([u8; 16], usize, usize)> = Vec::new();
            let colliding_targets_lower = collect_colliding_par2_targets(&job.work_dir, &sets);

            // Process primary PAR2 sets first so any obfuscated container misclassified as a
            // zero-prefixed heuristic PAR2 file (e.g. missing seg 0 + container header before an
            // embedded inner `.par2`) is verified, repaired, and claimed before heuristic-only
            // sets are considered.
            for (batch_idx, raw_batch_set_ids) in
                [primary_set_ids_ordered, heuristic_only_set_ids_ordered]
                    .into_iter()
                    .enumerate()
            {
                let mut batch_set_ids = Vec::with_capacity(raw_batch_set_ids.len());
                for sid in raw_batch_set_ids {
                    if batch_idx == 1 {
                        if let Some(source_names) = should_skip_heuristic_set(
                            &sid,
                            &heuristic_sources_by_set,
                            &claimed_protected_paths,
                        ) {
                            let set_short =
                                format!("{:02x}{:02x}{:02x}{:02x}", sid[0], sid[1], sid[2], sid[3]);
                            tracing::info!(
                                component = "par2",
                                nzo_id = %job.nzo_id,
                                set_id = %set_short,
                                sources = %format_capped_list(&source_names, 15),
                                "Skipping heuristic-only PAR2 set discovered inside a protected target file"
                            );
                            sets.remove(&sid);
                            continue;
                        }
                    }
                    batch_set_ids.push(sid);
                }
                if batch_set_ids.is_empty() {
                    continue;
                }

                let multi_set = batch_set_ids.len() > 1;
                // For multi-set batches, run Phase 1 across ALL sets in the batch first so we know
                // which canonical files are already owned by other sets and never scan them during
                // Phase 2.
                let mut prepared_sets: Vec<([u8; 16], Par2Set, Par2VerifyReport, u64)> =
                    Vec::with_capacity(batch_set_ids.len());
                let mut owned_by_set: HashMap<[u8; 16], Vec<PathBuf>> = HashMap::new();

                if multi_set {
                    for &sid in &batch_set_ids {
                        if cancel.load(Ordering::Relaxed) {
                            return Err(NzbError::Cancelled);
                        }
                        let mut set = sets.remove(&sid).unwrap();
                        let work_dir_v = job.work_dir.clone();
                        let sv_v = streaming_par2.clone();
                        let cancel_v = Arc::clone(&cancel);
                        let should_prune =
                            has_heuristic_files || !claimed_protected_paths.is_empty();
                        let claimed_v = if should_prune {
                            claimed_protected_paths.clone()
                        } else {
                            HashSet::new()
                        };
                        let verify_start = Instant::now();
                        let span = tracing::Span::current();
                        let (set, vrep) = tokio::task::spawn_blocking(move || {
                            let _enter = span.enter();
                            if should_prune {
                                prune_stale_recovery_slices(&mut set, &claimed_v);
                            }
                            let vrep = verify_par2_set_phase1_with_threads_cancellable(
                                &set,
                                &work_dir_v,
                                sv_v.as_deref(),
                                full_md5,
                                par2_verify_threads,
                                Some(&cancel_v),
                            )?;
                            Ok::<_, NzbError>((set, vrep))
                        })
                        .await
                        .map_err(|je| {
                            NzbError::Par2(format!("PAR2 verify worker panicked: {je}"))
                        })??;
                        let phase1_ms = verify_start.elapsed().as_millis() as u64;
                        prepared_sets.push((sid, set, vrep, phase1_ms));
                    }
                    owned_by_set = resolve_multi_set_owned_paths(&job.work_dir, &prepared_sets);
                } else {
                    for &sid in &batch_set_ids {
                        if cancel.load(Ordering::Relaxed) {
                            return Err(NzbError::Cancelled);
                        }
                        let mut set = sets.remove(&sid).unwrap();
                        let work_dir_v = job.work_dir.clone();
                        let prior_byte_repair =
                            par2_repair_reports.iter().any(|r: &Par2RepairReport| {
                                r.repaired_slices > 0 || !r.all_zero_copy_renames
                            });
                        let sv_v = if prior_byte_repair {
                            None
                        } else {
                            streaming_par2.clone()
                        };
                        let cancel_v = Arc::clone(&cancel);
                        let should_prune =
                            has_heuristic_files || !claimed_protected_paths.is_empty();
                        let exclude_v = claimed_protected_paths.clone();
                        let verify_start = Instant::now();
                        let span = tracing::Span::current();
                        let (set, vrep) = tokio::task::spawn_blocking(move || {
                            let _enter = span.enter();
                            if should_prune {
                                prune_stale_recovery_slices(&mut set, &exclude_v);
                            }
                            let vrep = if exclude_v.is_empty() {
                                verify_par2_set_with_threads_cancellable(
                                    &set,
                                    &work_dir_v,
                                    sv_v.as_deref(),
                                    full_md5,
                                    par2_verify_threads,
                                    Some(&cancel_v),
                                )?
                            } else {
                                verify_par2_set_with_exclusions_and_threads_cancellable(
                                    &set,
                                    &work_dir_v,
                                    sv_v.as_deref(),
                                    full_md5,
                                    &exclude_v,
                                    par2_verify_threads,
                                    Some(&cancel_v),
                                )?
                            };
                            Ok::<_, NzbError>((set, vrep))
                        })
                        .await
                        .map_err(|je| {
                            NzbError::Par2(format!("PAR2 verify worker panicked: {je}"))
                        })??;
                        let elapsed_ms = verify_start.elapsed().as_millis() as u64;
                        prepared_sets.push((sid, set, vrep, elapsed_ms));
                    }
                }

                for (sid, mut set, mut vrep, mut verify_elapsed_ms) in prepared_sets {
                    owned_by_set.remove(&sid);
                    if cancel.load(Ordering::Relaxed) {
                        return Err(NzbError::Cancelled);
                    }
                    if batch_idx == 1 {
                        if let Some(source_names) = should_skip_heuristic_set(
                            &sid,
                            &heuristic_sources_by_set,
                            &claimed_protected_paths,
                        ) {
                            let set_short =
                                format!("{:02x}{:02x}{:02x}{:02x}", sid[0], sid[1], sid[2], sid[3]);
                            tracing::info!(
                                component = "par2",
                                nzo_id = %job.nzo_id,
                                set_id = %set_short,
                                sources = %format_capped_list(&source_names, 15),
                                "Skipping heuristic-only PAR2 set discovered inside a protected target file"
                            );
                            continue;
                        }
                    }
                    if (has_heuristic_files || !claimed_protected_paths.is_empty())
                        && prune_stale_recovery_slices(&mut set, &claimed_protected_paths) > 0
                    {
                        update_report_recovery_slices(&set, &mut vrep);
                    }
                    let index_file = index_file_map
                        .get(&sid)
                        .cloned()
                        .unwrap_or_else(|| format!("{}.par2", &vrep.set_id[..8]));
                    if multi_set && vrep.needs_repair {
                        let mut exclude_extra = claimed_protected_paths.clone();
                        for (other_sid, paths) in &owned_by_set {
                            if *other_sid != sid {
                                exclude_extra.extend(paths.iter().cloned());
                            }
                        }
                        let work_dir_v = job.work_dir.clone();
                        let prior_byte_repair =
                            par2_repair_reports.iter().any(|r: &Par2RepairReport| {
                                r.repaired_slices > 0 || !r.all_zero_copy_renames
                            });
                        let sv_v = if prior_byte_repair {
                            None
                        } else {
                            streaming_par2.clone()
                        };
                        let cancel_v = Arc::clone(&cancel);
                        let phase2_start = Instant::now();
                        let span = tracing::Span::current();
                        let (s2, v2) = tokio::task::spawn_blocking(move || {
                            let _enter = span.enter();
                            verify_par2_set_phase2_with_streaming_cancellable(
                                &set,
                                &work_dir_v,
                                &mut vrep,
                                sv_v.as_deref(),
                                &exclude_extra,
                                Some(&cancel_v),
                            )?;
                            Ok::<_, NzbError>((set, vrep))
                        })
                        .await
                        .map_err(|je| {
                            NzbError::Par2(format!("PAR2 Phase 2 worker panicked: {je}"))
                        })??;
                        verify_elapsed_ms = verify_elapsed_ms
                            .saturating_add(phase2_start.elapsed().as_millis() as u64);
                        set = s2;
                        vrep = v2;
                    }
                    maybe_disambiguate_par2_set(
                        &job.nzo_id,
                        &index_file,
                        &job.work_dir,
                        sid,
                        &mut set,
                        &mut vrep,
                        &colliding_targets_lower,
                        &claimed_protected_paths,
                        &owned_by_set,
                        &mut verify_actions,
                    );
                    verify_actions.push(format!(
                        "PAR2 set {}: {}/{} slices valid (reread={}B)",
                        &vrep.set_id[..8],
                        vrep.valid_slices,
                        vrep.total_slices,
                        vrep.disk_reread_bytes
                    ));

                    if let Some(ignored_res) =
                        apply_quick_check_ext_ignore(&mut vrep, &cfg.quick_check_ext_ignore)
                    {
                        let decision = if ignored_res.non_ignored_needs_reconstruction {
                            "realign_only"
                        } else {
                            "skip_repair"
                        };
                        tracing::info!(
                            component = "par2",
                            nzo_id = %job.nzo_id,
                            set_id = %&vrep.set_id[..8],
                            index_file = %index_file,
                            skipped_files = %format_capped_list(&ignored_res.skipped_files, 15),
                            decision,
                            "PAR2 quick_check_ext_ignore skipped missing/damaged ignored extensions because all non-ignored files are intact"
                        );
                        let suffix = if ignored_res.non_ignored_needs_reconstruction {
                            "renaming/realigning intact non-ignored files"
                        } else {
                            "all non-ignored files intact, skipping repair"
                        };
                        verify_actions.push(format!(
                            "PAR2 set {}: skipped {} missing/damaged ignored file(s) ({}) via quick_check_ext_ignore; {}",
                            &vrep.set_id[..8],
                            ignored_res.skipped_files.len(),
                            ignored_res.skipped_files.join(", "),
                            suffix
                        ));
                    } else {
                        log_quick_check_ext_ignore_not_applied(
                            &job.nzo_id,
                            "outer",
                            &vrep,
                            &cfg.quick_check_ext_ignore,
                        );
                    }

                    log_par2_set_verification(
                        &job.nzo_id,
                        "outer",
                        &index_file,
                        &set,
                        &vrep,
                        &job.work_dir,
                        &cfg.quick_check_ext_ignore,
                        verify_elapsed_ms,
                    );

                    if vrep.needs_repair {
                        let has_unsafe_entries = vrep.files.iter().any(|f| f.unsafe_path);
                        // If an earlier set in this multi-set job already fetched extra `.par2` volumes
                        // into `work_dir`, merge any recovery slices for `sid` on disk BEFORE fetching more.
                        if !vrep.repairable && !has_unsafe_entries && any_recovery_fetched {
                            let work_dir_r = job.work_dir.clone();
                            let span = tracing::Span::current();
                            let (refreshed_set, refreshed_vrep) =
                                tokio::task::spawn_blocking(move || {
                                    let _enter = span.enter();
                                    let _ =
                                        refresh_recovery_slices(&mut set, &mut vrep, &work_dir_r)?;
                                    Ok::<_, NzbError>((set, vrep))
                                })
                                .await
                                .map_err(|je| {
                                    NzbError::Par2(format!("PAR2 refresh worker panicked: {je}"))
                                })??;
                            set = refreshed_set;
                            vrep = refreshed_vrep;
                            if (has_heuristic_files || !claimed_protected_paths.is_empty())
                                && prune_stale_recovery_slices(&mut set, &claimed_protected_paths)
                                    > 0
                            {
                                update_report_recovery_slices(&set, &mut vrep);
                            }
                        }

                        // On-demand recovery volume fetch if we don't have enough recovery blocks yet
                        if !vrep.repairable && !has_unsafe_entries {
                            let shortage = vrep
                                .missing_or_damaged_slices
                                .saturating_sub(vrep.available_recovery_slices);
                            let fetch_report =
                                fetcher.fetch_recovery_volumes(sid, shortage).await?;
                            if fetch_report.bytes_downloaded > 0 {
                                job.bytes_downloaded = job
                                    .bytes_downloaded
                                    .saturating_add(fetch_report.bytes_downloaded);
                                script_ctx.bytes_tried = script_ctx
                                    .bytes_tried
                                    .saturating_add(fetch_report.bytes_downloaded);
                            }
                            let mut added_recovery_blocks = 0usize;
                            if fetch_report.has_disk_volumes() {
                                any_recovery_fetched = true;
                                // Merge newly fetched recovery slices directly into `set` & `vrep`
                                // without re-reading any data files from disk!
                                let work_dir_r = job.work_dir.clone();
                                let span = tracing::Span::current();
                                let (refreshed_set, refreshed_vrep, added) =
                                    tokio::task::spawn_blocking(move || {
                                        let _enter = span.enter();
                                        let added = refresh_recovery_slices(
                                            &mut set,
                                            &mut vrep,
                                            &work_dir_r,
                                        )?;
                                        Ok::<_, NzbError>((set, vrep, added))
                                    })
                                    .await
                                    .map_err(|je| {
                                        NzbError::Par2(format!(
                                            "PAR2 refresh worker panicked: {je}"
                                        ))
                                    })??;
                                set = refreshed_set;
                                vrep = refreshed_vrep;
                                if (has_heuristic_files || !claimed_protected_paths.is_empty())
                                    && prune_stale_recovery_slices(
                                        &mut set,
                                        &claimed_protected_paths,
                                    ) > 0
                                {
                                    update_report_recovery_slices(&set, &mut vrep);
                                }
                                added_recovery_blocks = added;
                                tracing::info!(
                                    component = "par2",
                                    nzo_id = %job.nzo_id,
                                    set_id = %&vrep.set_id[..8],
                                    added_recovery_slices = added,
                                    needed_slices = vrep.missing_or_damaged_slices,
                                    available_slices = vrep.available_recovery_slices,
                                    repairable = vrep.repairable,
                                    "Merged fetched PAR2 recovery slices"
                                );
                            }
                            if fetch_report.attempted_volumes() > 0 {
                                verify_actions.push(format_par2_recovery_fetch_action(
                                    &fetch_report,
                                    added_recovery_blocks,
                                ));
                            }
                        }

                        if cancel.load(Ordering::Relaxed) {
                            return Err(NzbError::Cancelled);
                        }

                        // If PAR2 alone does not have enough recovery blocks, try RAR Recovery Record / `.rev`
                        // volumes when RAR candidates or `.rev` files are present, then re-verify PAR2.
                        if !vrep.repairable && !outer_rar_recovery_attempted {
                            let work_files_rr = list_non_meta_files(&job.work_dir)?;
                            let rar_cands = collect_rar_candidates(&work_files_rr);
                            let has_rev = work_files_rr.iter().any(|p| is_rar_rev_file(p));
                            if has_rev || !rar_cands.is_empty() {
                                outer_rar_recovery_attempted = true;
                                tracing::info!(
                                    component = "unpack",
                                    nzo_id = %job.nzo_id,
                                    trigger = "par2_shortfall",
                                    set_id = %&vrep.set_id[..8],
                                    has_rev,
                                    rar_candidates = rar_cands.len(),
                                    "Attempting RAR .rev/RR recovery before declaring PAR2 unrepairable"
                                );
                                if job.status != JobStatus::Repairing {
                                    job.status = JobStatus::Repairing;
                                    let _ = store.update_job(job);
                                }
                                let rrep =
                                    run_rar_recovery_in_dir(&job.work_dir, rar_cands, &cancel)
                                        .await?;
                                if rrep.did_repair() {
                                    had_rar_repair = true;
                                    record_rar_repaired_paths(
                                        &job.work_dir,
                                        &rrep,
                                        &mut rar_repaired_paths,
                                    );
                                    for act in &rrep.actions {
                                        verify_actions
                                            .push(sanitize_error_paths_for_config(act, cfg));
                                    }
                                    let mut exclude_extra = claimed_protected_paths.clone();
                                    for (other_sid, paths) in &owned_by_set {
                                        if *other_sid != sid {
                                            exclude_extra.extend(paths.iter().cloned());
                                        }
                                    }
                                    let work_dir_v2 = job.work_dir.clone();
                                    let cancel_v2 = Arc::clone(&cancel);
                                    let reverify_start = Instant::now();
                                    let span = tracing::Span::current();
                                    let (re_set, re_vrep) =
                                        tokio::task::spawn_blocking(move || {
                                            let _enter = span.enter();
                                            let rv =
                                            verify_par2_set_with_exclusions_and_threads_cancellable(
                                                &set,
                                                &work_dir_v2,
                                                None,
                                                full_md5,
                                                &exclude_extra,
                                                par2_verify_threads,
                                                Some(&cancel_v2),
                                            )?;
                                            Ok::<_, NzbError>((set, rv))
                                        })
                                        .await
                                        .map_err(
                                            |je| {
                                                NzbError::Par2(format!(
                                                    "PAR2 verify worker panicked: {je}"
                                                ))
                                            },
                                        )??;
                                    set = re_set;
                                    vrep = re_vrep;
                                    if (has_heuristic_files || !claimed_protected_paths.is_empty())
                                        && prune_stale_recovery_slices(
                                            &mut set,
                                            &claimed_protected_paths,
                                        ) > 0
                                    {
                                        update_report_recovery_slices(&set, &mut vrep);
                                    }
                                    maybe_disambiguate_par2_set(
                                        &job.nzo_id,
                                        &index_file,
                                        &job.work_dir,
                                        sid,
                                        &mut set,
                                        &mut vrep,
                                        &colliding_targets_lower,
                                        &claimed_protected_paths,
                                        &owned_by_set,
                                        &mut verify_actions,
                                    );
                                    verify_actions.push(format!(
                                        "PAR2 re-verify after RAR recovery ({}): {}/{} slices valid",
                                        &vrep.set_id[..8],
                                        vrep.valid_slices,
                                        vrep.total_slices
                                    ));
                                    if let Some(ignored_res) = apply_quick_check_ext_ignore(
                                        &mut vrep,
                                        &cfg.quick_check_ext_ignore,
                                    ) {
                                        let decision =
                                            if ignored_res.non_ignored_needs_reconstruction {
                                                "realign_only"
                                            } else {
                                                "skip_repair"
                                            };
                                        tracing::info!(
                                            component = "par2",
                                            nzo_id = %job.nzo_id,
                                            set_id = %&vrep.set_id[..8],
                                            index_file = %index_file,
                                            skipped_files = %format_capped_list(&ignored_res.skipped_files, 15),
                                            decision,
                                            "PAR2 quick_check_ext_ignore applied after RAR recovery"
                                        );
                                        let suffix = if ignored_res.non_ignored_needs_reconstruction
                                        {
                                            "renaming/realigning intact non-ignored files"
                                        } else {
                                            "all non-ignored files intact, skipping repair"
                                        };
                                        verify_actions.push(format!(
                                            "PAR2 set {}: skipped {} missing/damaged ignored file(s) ({}) via quick_check_ext_ignore; {}",
                                            &vrep.set_id[..8],
                                            ignored_res.skipped_files.len(),
                                            ignored_res.skipped_files.join(", "),
                                            suffix
                                        ));
                                    }
                                    log_par2_set_verification(
                                        &job.nzo_id,
                                        "outer_after_rar_recovery",
                                        &index_file,
                                        &set,
                                        &vrep,
                                        &job.work_dir,
                                        &cfg.quick_check_ext_ignore,
                                        reverify_start.elapsed().as_millis() as u64,
                                    );
                                }
                            }
                        }

                        if !vrep.needs_repair {
                            record_claimed_protected_paths(
                                &job.work_dir,
                                &vrep,
                                None,
                                &mut claimed_protected_paths,
                            );
                            record_par2_covered_paths(
                                &job.work_dir,
                                &set,
                                &vrep,
                                None,
                                &mut par2_covered_paths,
                                &mut par2_reconstructed_from_scratch_specs,
                            );
                            processed_par2_set_stats.push((
                                sid,
                                set.files.len(),
                                vrep.total_slices.max(set.total_input_slices()),
                            ));
                            par2_verify_reports.push(vrep);
                            all_sets_ok &= true;
                            continue;
                        }

                        if !vrep.repairable {
                            let unsafe_names: Vec<&str> = vrep
                                .files
                                .iter()
                                .filter(|f| f.unsafe_path)
                                .map(|f| f.filename.as_str())
                                .collect();
                            let shortfall_slices = vrep
                                .missing_or_damaged_slices
                                .saturating_sub(vrep.available_recovery_slices);
                            if cfg.keep_broken_archives {
                                tracing::warn!(
                                    component = "par2",
                                    nzo_id = %job.nzo_id,
                                    set_id = %&vrep.set_id[..8],
                                    index_file = %index_file,
                                    needed_slices = vrep.missing_or_damaged_slices,
                                    available_slices = vrep.available_recovery_slices,
                                    shortfall_slices,
                                    unsafe_paths = !unsafe_names.is_empty(),
                                    keep_broken_archives = cfg.keep_broken_archives,
                                    "PAR2 set unrepairable; continuing due to keep_broken_archives"
                                );
                            } else {
                                tracing::error!(
                                    component = "par2",
                                    nzo_id = %job.nzo_id,
                                    set_id = %&vrep.set_id[..8],
                                    index_file = %index_file,
                                    needed_slices = vrep.missing_or_damaged_slices,
                                    available_slices = vrep.available_recovery_slices,
                                    shortfall_slices,
                                    unsafe_paths = !unsafe_names.is_empty(),
                                    keep_broken_archives = cfg.keep_broken_archives,
                                    "PAR2 set unrepairable"
                                );
                            }
                            let msg = if !unsafe_names.is_empty() {
                                format!(
                                    "PAR2 verification failed for set {}: unrepresentable filename(s): {:?}",
                                    &vrep.set_id[..8],
                                    unsafe_names
                                )
                            } else {
                                format!(
                                    "PAR2 repair failed for set {}: need {} blocks, only {} available",
                                    &vrep.set_id[..8],
                                    vrep.missing_or_damaged_slices,
                                    vrep.available_recovery_slices
                                )
                            };
                            if cfg.keep_broken_archives {
                                let warn_msg =
                                    format!("{msg}; continuing due to keep_broken_archives");
                                verify_actions.push(warn_msg.clone());
                                let _ = store.record_warning("WARNING", &warn_msg);
                                partial_broken_reasons.push(msg);
                                partial_broken_pp_status |= 1;
                                collect_damaged_par2_paths(
                                    &job.work_dir,
                                    &vrep,
                                    &mut broken_output_files,
                                );
                                record_claimed_protected_paths(
                                    &job.work_dir,
                                    &vrep,
                                    None,
                                    &mut claimed_protected_paths,
                                );
                                let mut ignored_scratch = Vec::new();
                                record_par2_covered_paths(
                                    &job.work_dir,
                                    &set,
                                    &vrep,
                                    None,
                                    &mut par2_broken_covered_paths,
                                    &mut ignored_scratch,
                                );
                                par2_verify_reports.push(vrep);
                                all_sets_ok = false;
                                any_par2_set_failed = true;
                                continue;
                            }
                            verify_actions.push(msg.clone());
                            stages.push(StageLogEntry {
                                name: "Repair".into(),
                                actions: verify_actions,
                            });
                            par2_verify_reports.push(vrep);
                            job.fail_message = msg.clone();
                            let script_log = maybe_run_pp_script(
                                cfg,
                                job,
                                &job.work_dir,
                                1,
                                false,
                                &[],
                                primary_group,
                                &script_ctx,
                                faults,
                            )
                            .await;
                            return Ok(PostProcResult::Failed {
                                reason: msg,
                                stages,
                                script_log,
                            });
                        }

                        if job.status != JobStatus::Repairing {
                            job.status = JobStatus::Repairing;
                            let _ = store.update_job(job);
                        }
                        let work_dir_rep = job.work_dir.clone();
                        let par2_inplace = cfg.par2_inplace;
                        let par2_threads = cfg.par2_threads;
                        let par2_memory_mb = cfg.par2_memory_mb;
                        let cancel_rep = Arc::clone(&cancel);
                        let repair_start = Instant::now();
                        tracing::info!(
                            component = "par2",
                            nzo_id = %job.nzo_id,
                            set_id = %&vrep.set_id[..8],
                            index_file = %index_file,
                            needed_slices = vrep.missing_or_damaged_slices,
                            available_slices = vrep.available_recovery_slices,
                            threads = par2_threads,
                            in_place = par2_inplace,
                            "PAR2 repair started"
                        );
                        let span = tracing::Span::current();
                        let (repaired_set, repaired_vrep, rrep) =
                            tokio::task::spawn_blocking(move || {
                                let _enter = span.enter();
                                let rrep = repair_par2_set_cancellable(
                                    &set,
                                    &work_dir_rep,
                                    &vrep,
                                    par2_inplace,
                                    par2_threads,
                                    par2_memory_mb,
                                    Some(&cancel_rep),
                                )?;
                                Ok::<_, NzbError>((set, vrep, rrep))
                            })
                            .await
                            .map_err(|je| {
                                NzbError::Par2(format!("PAR2 repair worker panicked: {je}"))
                            })??;
                        let repair_elapsed_ms = repair_start.elapsed().as_millis() as u64;
                        set = repaired_set;
                        vrep = repaired_vrep;
                        tracing::info!(
                            component = "par2",
                            nzo_id = %job.nzo_id,
                            set_id = %&vrep.set_id[..8],
                            repaired_slices = rrep.repaired_slices,
                            repaired_files = %format_capped_list(&rrep.repaired_files, 15),
                            in_place = rrep.in_place,
                            verified_after_repair = rrep.verified_after_repair,
                            disk_read_bytes = rrep.disk_read_bytes,
                            stripes = rrep.stripes,
                            stripe_size = rrep.stripe_size,
                            read_ms = rrep.read_ms,
                            gf_ms = rrep.gf_ms,
                            write_ms = rrep.write_ms,
                            sync_ms = rrep.sync_ms,
                            elapsed_ms = repair_elapsed_ms,
                            "PAR2 repair finished"
                        );
                        if rrep.verified_after_repair {
                            sync_par2_renamed_job_files(store, &job.nzo_id, &job.work_dir, &vrep);
                            record_par2_covered_paths(
                                &job.work_dir,
                                &set,
                                &vrep,
                                Some(&rrep),
                                &mut par2_covered_paths,
                                &mut par2_reconstructed_from_scratch_specs,
                            );
                        }
                        let total_read_bytes =
                            vrep.disk_reread_bytes.saturating_add(rrep.disk_read_bytes);
                        if rrep.repaired_slices == 0 && !rrep.repaired_files.is_empty() {
                            verify_actions.push(format!(
                                "Reconstructed/realigned {:?} (0 recovery slices needed, repair_read={}B, total_reread={}B)",
                                rrep.repaired_files,
                                rrep.disk_read_bytes,
                                total_read_bytes
                            ));
                        } else {
                            verify_actions.push(format!(
                                "Repaired {} slice(s) in-place={} across {:?} (repair_read={}B, total_reread={}B)",
                                rrep.repaired_slices,
                                rrep.in_place,
                                rrep.repaired_files,
                                rrep.disk_read_bytes,
                                total_read_bytes
                            ));
                        }
                        record_claimed_protected_paths(
                            &job.work_dir,
                            &vrep,
                            Some(&rrep),
                            &mut claimed_protected_paths,
                        );
                        par2_repair_reports.push(rrep);
                    } else {
                        record_claimed_protected_paths(
                            &job.work_dir,
                            &vrep,
                            None,
                            &mut claimed_protected_paths,
                        );
                        record_par2_covered_paths(
                            &job.work_dir,
                            &set,
                            &vrep,
                            None,
                            &mut par2_covered_paths,
                            &mut par2_reconstructed_from_scratch_specs,
                        );
                    }

                    processed_par2_set_stats.push((
                        sid,
                        set.files.len(),
                        vrep.total_slices.max(set.total_input_slices()),
                    ));
                    par2_verify_reports.push(vrep);
                    all_sets_ok &= true;
                }
            }
            for (sid, file_count, total_slices) in processed_par2_set_stats {
                let Some(sources) = par2_sources_by_set.get(&sid) else {
                    continue;
                };
                let active_sources: Vec<&Par2SourceFileInfo> = sources
                    .iter()
                    .filter(|src| !path_matches_path_set(&claimed_protected_paths, &src.path))
                    .collect();
                let has_obfuscated_source = active_sources.iter().any(|src| {
                    !src.path
                        .extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("par2"))
                });
                if !has_obfuscated_source {
                    continue;
                }
                let has_index_only_source = active_sources
                    .iter()
                    .any(|src| src.has_metadata && !src.has_recovery_slices);
                if !has_index_only_source {
                    let est_index = 4096u64
                        .saturating_add((file_count as u64).saturating_mul(256))
                        .saturating_add((total_slices as u64).saturating_mul(24));
                    let max_allowed_bytes = est_index.saturating_mul(4).max(262_144);
                    missing_obf_index_max_bytes.push(max_allowed_bytes);
                }
            }
            verified_ok = all_sets_ok;
            stages.push(StageLogEntry {
                name: "Repair".into(),
                actions: verify_actions,
            });
        } else if !verify_actions.is_empty() {
            append_repair_stage_actions(&mut stages, verify_actions);
        }

        // Step 1b: Attempt RAR Recovery Record / `.rev` repair when incomplete non-PAR2 file(s)
        // remain uncovered after PAR2 (e.g. `pp=Repair` with RAR5 `-rr` / `.rev` and no PAR2),
        // before running the SFV fallback so repaired RAR volumes pass SFV verification.
        if !outer_rar_recovery_attempted {
            let job_files_rr = store.get_job_files(&job.nzo_id)?;
            let non_par2_data_count_rr = job_files_rr
                .iter()
                .filter(|f| {
                    !f.deleted
                        && !f.is_par2
                        && !f.is_par2_recovery
                        && !is_rar_rev_file(Path::new(&f.filename))
                        && !is_quick_check_ignored_file(&f.filename, &cfg.quick_check_ext_ignore)
                })
                .count();
            let mut has_uncovered_incomplete = false;
            for f in &job_files_rr {
                if f.deleted || f.is_par2 || f.is_par2_recovery {
                    continue;
                }
                if is_rar_rev_file(Path::new(&f.filename)) {
                    continue;
                }
                let segs = store.get_file_segments(&job.nzo_id, f.file_index)?;
                if count_incomplete_segments(&segs) == 0 && !file_has_incomplete_assembly(f, &segs)
                {
                    continue;
                }
                let fpath = job.work_dir.join(&f.filename);
                if path_matches_path_set(&par2_covered_paths, &fpath)
                    || path_matches_path_set(&par2_broken_covered_paths, &fpath)
                    || path_matches_path_set(&broken_output_files, &fpath)
                    || path_matches_path_set(&rar_repaired_paths, &fpath)
                {
                    continue;
                }
                if is_quick_check_ignored_file(&f.filename, &cfg.quick_check_ext_ignore)
                    && non_par2_data_count_rr > 0
                {
                    continue;
                }
                if fpath.is_file()
                    && path_matches_path_set(&par2_detected_paths, &fpath)
                    && !path_matches_path_set(&claimed_protected_paths, &fpath)
                {
                    continue;
                }
                has_uncovered_incomplete = true;
                break;
            }

            if has_uncovered_incomplete {
                let work_files_rr = list_non_meta_files(&job.work_dir)?;
                let rar_cands = collect_rar_candidates(&work_files_rr);
                let has_rev = work_files_rr.iter().any(|p| is_rar_rev_file(p));
                if has_rev || !rar_cands.is_empty() {
                    outer_rar_recovery_attempted = true;
                    tracing::info!(
                        component = "unpack",
                        nzo_id = %job.nzo_id,
                        trigger = "step1_uncovered_incomplete",
                        has_rev,
                        rar_candidates = rar_cands.len(),
                        "Attempting RAR .rev/RR recovery for uncovered incomplete file(s)"
                    );
                    if job.status != JobStatus::Repairing {
                        job.status = JobStatus::Repairing;
                        let _ = store.update_job(job);
                    }
                    let rrep = run_rar_recovery_in_dir(&job.work_dir, rar_cands, &cancel).await?;
                    if rrep.did_repair() {
                        had_rar_repair = true;
                        if !any_par2_set_failed {
                            verified_ok = true;
                        }
                        record_rar_repaired_paths(&job.work_dir, &rrep, &mut rar_repaired_paths);
                        let sanitized: Vec<String> = rrep
                            .actions
                            .iter()
                            .map(|a| sanitize_error_paths_for_config(a, cfg))
                            .collect();
                        append_repair_stage_actions(&mut stages, sanitized);
                    }
                }
            }
        }

        // Step 1c: SFV fallback when no PAR2 files are present (runs after Step 1b RAR `.rev`/RR
        // repair so repaired RAR volumes pass SFV verification).
        if par2_paths.is_empty() && cfg.sfv_check {
            let sfv_files = find_sfv_files(&job.work_dir)?;
            if !sfv_files.is_empty() {
                let sfv_job_files = store.get_job_files(&job.nzo_id)?;
                let mut incomplete_job_paths: HashSet<PathBuf> = HashSet::new();
                for f in &sfv_job_files {
                    if f.deleted {
                        continue;
                    }
                    let fpath = job.work_dir.join(&f.filename);
                    if path_matches_path_set(&rar_repaired_paths, &fpath) {
                        continue;
                    }
                    let segs = store.get_file_segments(&job.nzo_id, f.file_index)?;
                    if count_incomplete_segments(&segs) > 0
                        || file_has_incomplete_assembly(f, &segs)
                    {
                        insert_normalized_path(&mut incomplete_job_paths, fpath);
                    }
                }
                let (skipped_incomplete_sfv_files, complete_sfv_files): (
                    Vec<PathBuf>,
                    Vec<PathBuf>,
                ) = sfv_files
                    .into_iter()
                    .partition(|p| path_matches_path_set(&incomplete_job_paths, p));

                let mut sfv_actions: Vec<String> = Vec::new();
                if !skipped_incomplete_sfv_files.is_empty() {
                    let skipped_names: Vec<String> = skipped_incomplete_sfv_files
                        .iter()
                        .filter_map(|p| p.file_name().map(|s| s.to_string_lossy().into_owned()))
                        .collect();
                    tracing::warn!(
                        component = "postproc",
                        nzo_id = %job.nzo_id,
                        skipped_sfv_files = %format_capped_list(&skipped_names, 10),
                        "Skipping incomplete SFV file(s) during SFV verification"
                    );
                    sfv_actions.push(format!(
                        "Skipped {} incomplete SFV file(s)",
                        skipped_incomplete_sfv_files.len()
                    ));
                }

                let has_non_aux_data_file = if !sfv_job_files.is_empty() {
                    sfv_job_files.iter().any(|f| {
                        !f.deleted
                            && !f.is_par2
                            && !f.is_par2_recovery
                            && !is_rar_rev_file(Path::new(&f.filename))
                            && !is_quick_check_ignored_file(
                                &f.filename,
                                &cfg.quick_check_ext_ignore,
                            )
                    })
                } else {
                    list_non_meta_files(&job.work_dir)?.iter().any(|p| {
                        let name = p
                            .file_name()
                            .map(|s| s.to_string_lossy())
                            .unwrap_or_default();
                        !p.extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|e| e.eq_ignore_ascii_case("par2"))
                            && !is_rar_rev_file(p)
                            && !is_quick_check_ignored_file(&name, &cfg.quick_check_ext_ignore)
                    })
                };

                if !complete_sfv_files.is_empty() {
                    let sfv_names: Vec<String> = complete_sfv_files
                        .iter()
                        .filter_map(|p| p.file_name().map(|s| s.to_string_lossy().into_owned()))
                        .collect();
                    let work_dir_sfv = job.work_dir.clone();
                    let ignore_exts = cfg.quick_check_ext_ignore.clone();
                    let incomplete_job_paths_sfv = incomplete_job_paths.clone();
                    let sfv_start = Instant::now();
                    let span = tracing::Span::current();
                    let sfv_res = tokio::task::spawn_blocking(move || {
                        let _enter = span.enter();
                        verify_sfv_files(
                            &work_dir_sfv,
                            &complete_sfv_files,
                            &ignore_exts,
                            has_non_aux_data_file,
                            &incomplete_job_paths_sfv,
                        )
                    })
                    .await
                    .map_err(|je| NzbError::Par2(format!("SFV worker panicked: {je}")))?;
                    let sfv_elapsed_ms = sfv_start.elapsed().as_millis() as u64;
                    match sfv_res {
                        Ok(report) => {
                            let count = report.verified_count;
                            sfv_verified_siblings = report.verified_sibling_matches;
                            if count > 0 {
                                verified_ok = true;
                            }
                            tracing::info!(
                                component = "postproc",
                                nzo_id = %job.nzo_id,
                                sfv_files = %format_capped_list(&sfv_names, 10),
                                checked_files = count,
                                elapsed_ms = sfv_elapsed_ms,
                                "SFV verification passed"
                            );
                            sfv_actions.push(format!("SFV verified {count} file(s)"));
                            stages.push(StageLogEntry {
                                name: "Verify".into(),
                                actions: sfv_actions,
                            });
                        }
                        Err(e) => {
                            let reason = sanitize_error_paths_for_config(
                                &format!("SFV verification failed: {e}"),
                                cfg,
                            );
                            tracing::warn!(
                                component = "postproc",
                                nzo_id = %job.nzo_id,
                                sfv_files = %format_capped_list(&sfv_names, 10),
                                reason = %reason,
                                elapsed_ms = sfv_elapsed_ms,
                                "SFV verification failed"
                            );
                            sfv_actions.push(reason.clone());
                            stages.push(StageLogEntry {
                                name: "Verify".into(),
                                actions: sfv_actions,
                            });
                            job.fail_message = reason.clone();
                            let script_log = maybe_run_pp_script(
                                cfg,
                                job,
                                &job.work_dir,
                                1,
                                false,
                                &[],
                                primary_group,
                                &script_ctx,
                                faults,
                            )
                            .await;
                            return Ok(PostProcResult::Failed {
                                reason,
                                stages,
                                script_log,
                            });
                        }
                    }
                } else if !sfv_actions.is_empty() {
                    stages.push(StageLogEntry {
                        name: "Verify".into(),
                        actions: sfv_actions,
                    });
                }
            }
        }
    }

    // Check `only_process_verified` switch
    let skip_unpack = cfg.only_process_verified
        && !verified_ok
        && job.pp_level.as_i32() >= PostProcessLevel::Unpack.as_i32();
    if skip_unpack {
        tracing::info!(
            component = "unpack",
            nzo_id = %job.nzo_id,
            only_process_verified = cfg.only_process_verified,
            verified_ok,
            "Skipping unpack because only_process_verified is enabled and job was not verified"
        );
    }

    // Step 2: Unpack (Level >= 2)
    let mut unpack_staging = job.work_dir.join(format!("_UNPACK_{}", job.nzo_id));
    let mut unpack_on_target_fs = false;
    let mut remote_staging_guard = StagingDirGuard::new();
    let mut used_direct_unpack = false;
    let mut archive_source_files: HashSet<PathBuf> = HashSet::new();
    let mut expected_extracted_files: Vec<PathBuf> = Vec::new();
    let mut extracted_any = false;

    if !skip_unpack && job.pp_level.as_i32() >= PostProcessLevel::Unpack.as_i32() {
        if job.status != JobStatus::Unpacking {
            job.status = JobStatus::Unpacking;
            let _ = store.update_job(job);
        }
        let mut unpack_actions = Vec::new();
        let name_pw =
            crate::engine::extract_braced_password_after_cat_prefix(&job.name).or_else(|| {
                job.source
                    .original_filename
                    .as_deref()
                    .and_then(crate::engine::extract_braced_password_after_cat_prefix)
            });
        let nzb_meta_pw = load_job_nzb_meta_password(store, job);
        let passwords = resolve_password_candidates(
            job.password.as_deref(),
            name_pw.as_deref(),
            nzb_meta_pw.as_deref(),
            indexer_header_pw,
            cfg.password_file.as_deref(),
        );

        // Reuse Direct Unpack results when no byte-level repair occurred (including pure zero-copy
        // PAR2 atomic renames where every archive volume is remapped and no new archive appeared).
        if let Some(du_rep) = direct_unpack_report {
            match evaluate_direct_unpack_reuse(
                &job.work_dir,
                &unpack_staging,
                &du_rep,
                &par2_repair_reports,
                had_rar_repair,
                partial_broken_pp_status,
                &passwords,
            )? {
                DirectUnpackReuseDecision::Reuse {
                    remapped_sources,
                    renamed_volumes,
                } => {
                    used_direct_unpack = true;
                    extracted_any = true;
                    expected_extracted_files.extend(du_rep.extracted_files.iter().cloned());
                    record_extract_password_meta(
                        &du_rep,
                        &passwords,
                        job.password.as_deref(),
                        &mut script_ctx,
                    );
                    for src in remapped_sources {
                        insert_normalized_path(&mut archive_source_files, src);
                    }
                    let du_extracted_bytes: u64 = du_rep
                        .extracted_files
                        .iter()
                        .filter_map(|p| std::fs::metadata(p).ok().map(|m| m.len()))
                        .sum();
                    let du_nested_archives = find_archive_entrypoints_with_passwords(
                        &du_rep.extracted_files,
                        &passwords,
                    )
                    .len();
                    let direct_unpack_mode = if renamed_volumes > 0 {
                        "reused_after_zero_copy_rename"
                    } else {
                        "reused"
                    };
                    tracing::info!(
                        component = "unpack",
                        nzo_id = %job.nzo_id,
                        direct_unpack = direct_unpack_mode,
                        renamed_volumes,
                        format = archive_format_label(Some(du_rep.format)),
                        volumes = du_rep.source_volumes.len(),
                        extracted_files = du_rep.extracted_files.len(),
                        extracted_bytes = du_extracted_bytes,
                        nested_archives = du_nested_archives,
                        collision_renames = du_rep.collision_renames,
                        encrypted = du_rep.encrypted,
                        password_source = %du_rep.used_password_source.as_deref().unwrap_or("none"),
                        "Reused Direct Unpack output"
                    );
                    if renamed_volumes > 0 {
                        unpack_actions.push(format!(
                            "Direct Unpack completed ({} file(s) extracted; reused after {} zero-copy PAR2 rename(s))",
                            du_rep.extracted_files.len(),
                            renamed_volumes
                        ));
                    } else {
                        unpack_actions.push(format!(
                            "Direct Unpack completed ({} file(s) extracted)",
                            du_rep.extracted_files.len()
                        ));
                    }
                    if du_rep.collision_renames > 0 {
                        unpack_actions.push(format!(
                            "Renamed {} colliding archive member(s)",
                            du_rep.collision_renames
                        ));
                    }
                }
                DirectUnpackReuseDecision::Fallback { reason } => {
                    tracing::info!(
                        component = "unpack",
                        nzo_id = %job.nzo_id,
                        direct_unpack = "fallback",
                        reason = reason,
                        "Falling back from Direct Unpack to full extraction"
                    );
                    // Clean up any stale _UNPACK_ from pre-repair Direct Unpack
                    if unpack_staging.exists() {
                        if let Err(e) = std::fs::remove_dir_all(&unpack_staging) {
                            let warn_msg = sanitize_error_paths_for_config(
                                &format!(
                                    "Failed to clean pre-repair unpack staging directory: {e}"
                                ),
                                cfg,
                            );
                            unpack_actions.push(warn_msg.clone());
                            let _ = store.record_warning("WARNING", &warn_msg);
                        }
                    }
                    unpack_actions.push(format!(
                        "Fell back from Direct Unpack to full extraction ({reason})"
                    ));
                }
            }
        }

        if !used_direct_unpack {
            // Clear any stale `_UNPACK_` staging directory left behind by a prior crashed or
            // interrupted run so `create_new` extraction never collides with stale partial files.
            if unpack_staging.exists() {
                if let Err(e) = std::fs::remove_dir_all(&unpack_staging) {
                    let warn_msg = sanitize_error_paths_for_config(
                        &format!("Failed to clear stale unpack staging directory: {e}"),
                        cfg,
                    );
                    unpack_actions.push(warn_msg.clone());
                    let _ = store.record_warning("WARNING", &warn_msg);
                }
            }
            let mut work_files = list_non_meta_files(&job.work_dir)?;
            let mut first_archives =
                find_archive_entrypoints_with_passwords(&work_files, &passwords);

            // Pre-unpack RAR recovery when `.rev` volumes can reconstruct a missing first volume
            // or a `.rar` volume has a corrupted header signature repairable via embedded RR / `.rev`.
            if !outer_rar_recovery_attempted
                && needs_pre_unpack_rar_recovery(&work_files, &first_archives)
            {
                outer_rar_recovery_attempted = true;
                let rar_cands = collect_rar_candidates(&work_files);
                tracing::info!(
                    component = "unpack",
                    nzo_id = %job.nzo_id,
                    trigger = "pre_unpack_missing_or_corrupt_header",
                    rar_candidates = rar_cands.len(),
                    "Attempting pre-unpack RAR .rev/RR recovery"
                );
                if job.status != JobStatus::Repairing {
                    job.status = JobStatus::Repairing;
                    let _ = store.update_job(job);
                }
                let rrep = run_rar_recovery_in_dir(&job.work_dir, rar_cands, &cancel).await?;
                if rrep.did_repair() {
                    record_rar_repaired_paths(&job.work_dir, &rrep, &mut rar_repaired_paths);
                    let sanitized: Vec<String> = rrep
                        .actions
                        .iter()
                        .map(|a| sanitize_error_paths_for_config(a, cfg))
                        .collect();
                    unpack_actions.extend(sanitized.iter().cloned());
                    append_repair_stage_actions(&mut stages, sanitized);
                    work_files = list_non_meta_files(&job.work_dir)?;
                    first_archives =
                        find_archive_entrypoints_with_passwords(&work_files, &passwords);
                }
                if job.status != JobStatus::Unpacking {
                    job.status = JobStatus::Unpacking;
                    let _ = store.update_job(job);
                }
            }

            // Persist a resumable post-processing checkpoint before unpacking so a paused job
            // (e.g. waiting for a password after PAR2 renamed obfuscated files) resumes directly
            // in post-processing across restarts without re-downloading articles.
            if !work_files.is_empty() {
                persist_postproc_checkpoint(
                    store,
                    &job.nzo_id,
                    &job.work_dir,
                    "unpack",
                    verified_ok,
                    &work_files,
                )
                .await;
            }

            if !first_archives.is_empty() {
                if let Some(remote_unpack) = try_prepare_target_fs_unpack_staging(cfg, job, faults)
                {
                    remote_staging_guard.track(remote_unpack.clone());
                    unpack_staging = remote_unpack;
                    unpack_on_target_fs = true;
                }
                let pw_sources = summarize_password_sources(&passwords);
                tracing::info!(
                    component = "unpack",
                    nzo_id = %job.nzo_id,
                    sets = first_archives.len(),
                    archives = %summarize_archive_sets(&first_archives, &work_files),
                    password_candidates = passwords.len(),
                    password_sources = %pw_sources,
                    flat = cfg.flat_unpack,
                    keep_broken_archives = cfg.keep_broken_archives,
                    unpack_staging_mode = if unpack_on_target_fs {
                        "target_fs"
                    } else {
                        "local"
                    },
                    "Archive sets discovered for unpack"
                );
                std::fs::create_dir_all(&unpack_staging)?;
                for arch in first_archives {
                    if cancel.load(Ordering::Relaxed) {
                        let _ = std::fs::remove_dir_all(&unpack_staging);
                        return Err(NzbError::Cancelled);
                    }
                    let arch_fmt = detect_archive_format(&arch);
                    let arch_fmt_label = archive_format_label(arch_fmt);
                    let arch_name = arch
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_else(|| arch.display().to_string());
                    let is_rar =
                        matches!(arch_fmt, Some(ArchiveFormat::Rar4 | ArchiveFormat::Rar5));
                    let extract_opts = ExtractOptions {
                        flat: cfg.flat_unpack,
                        keep_broken: cfg.keep_broken_archives,
                    };
                    let extract_start = Instant::now();
                    let mut outcome = match run_extract_in_blocking(
                        &arch,
                        &work_files,
                        &unpack_staging,
                        extract_opts,
                        &passwords,
                        &cancel,
                    )
                    .await
                    {
                        Ok(o) => o,
                        Err(NzbError::Cancelled) => {
                            let _ = std::fs::remove_dir_all(&unpack_staging);
                            return Err(NzbError::Cancelled);
                        }
                        Err(e) => return Err(e),
                    };

                    // On RAR corruption or partial extraction, attempt RAR Recovery Record / `.rev` repair once
                    // before failing or settling for partial output.
                    if is_rar
                        && !outer_rar_recovery_attempted
                        && matches!(
                            outcome,
                            ExtractOutcome::Corrupt(_) | ExtractOutcome::PartialCorrupt { .. }
                        )
                    {
                        outer_rar_recovery_attempted = true;
                        let rar_cands = collect_rar_candidates(&work_files);
                        tracing::info!(
                            component = "unpack",
                            nzo_id = %job.nzo_id,
                            trigger = "corrupt_extract_retry",
                            archive = %arch_name,
                            rar_candidates = rar_cands.len(),
                            "Attempting RAR .rev/RR recovery after corrupt extraction"
                        );
                        if job.status != JobStatus::Repairing {
                            job.status = JobStatus::Repairing;
                            let _ = store.update_job(job);
                        }
                        let rrep = match run_rar_recovery_in_dir(&job.work_dir, rar_cands, &cancel)
                            .await
                        {
                            Ok(r) => r,
                            Err(NzbError::Cancelled) => {
                                let _ = std::fs::remove_dir_all(&unpack_staging);
                                return Err(NzbError::Cancelled);
                            }
                            Err(e) => return Err(e),
                        };
                        if job.status != JobStatus::Unpacking {
                            job.status = JobStatus::Unpacking;
                            let _ = store.update_job(job);
                        }
                        if rrep.did_repair() {
                            record_rar_repaired_paths(
                                &job.work_dir,
                                &rrep,
                                &mut rar_repaired_paths,
                            );
                            if let ExtractOutcome::PartialCorrupt { ref report, .. } = outcome {
                                for f in &report.extracted_files {
                                    let _ = std::fs::remove_file(f);
                                }
                            }
                            let sanitized: Vec<String> = rrep
                                .actions
                                .iter()
                                .map(|a| sanitize_error_paths_for_config(a, cfg))
                                .collect();
                            unpack_actions.extend(sanitized.iter().cloned());
                            append_repair_stage_actions(&mut stages, sanitized);
                            work_files = list_non_meta_files(&job.work_dir)?;
                            outcome = match run_extract_in_blocking(
                                &arch,
                                &work_files,
                                &unpack_staging,
                                extract_opts,
                                &passwords,
                                &cancel,
                            )
                            .await
                            {
                                Ok(o) => o,
                                Err(NzbError::Cancelled) => {
                                    let _ = std::fs::remove_dir_all(&unpack_staging);
                                    return Err(NzbError::Cancelled);
                                }
                                Err(e) => return Err(e),
                            };
                        }
                    }

                    let extract_elapsed_ms = extract_start.elapsed().as_millis() as u64;
                    match outcome {
                        ExtractOutcome::Success(rep) => {
                            for ef in &rep.extracted_files {
                                if !ef.is_file() {
                                    return Err(NzbError::Storage(format!(
                                        "Extracted file disappeared during unpack: {}",
                                        ef.file_name()
                                            .map(|s| s.to_string_lossy().into_owned())
                                            .unwrap_or_else(|| "unknown".into())
                                    )));
                                }
                            }
                            extracted_any = true;
                            expected_extracted_files.extend(rep.extracted_files.iter().cloned());
                            record_extract_password_meta(
                                &rep,
                                &passwords,
                                job.password.as_deref(),
                                &mut script_ctx,
                            );
                            for src in &rep.source_volumes {
                                archive_source_files.insert(src.clone());
                            }
                            let extracted_bytes: u64 = rep
                                .extracted_files
                                .iter()
                                .filter_map(|p| std::fs::metadata(p).ok().map(|m| m.len()))
                                .sum();
                            let nested_archives = find_archive_entrypoints_with_passwords(
                                &rep.extracted_files,
                                &passwords,
                            )
                            .len();
                            tracing::info!(
                                component = "unpack",
                                nzo_id = %job.nzo_id,
                                format = archive_format_label(Some(rep.format)),
                                archive = %arch_name,
                                volumes = rep.source_volumes.len(),
                                extracted_files = rep.extracted_files.len(),
                                extracted_bytes,
                                nested_archives,
                                collision_renames = rep.collision_renames,
                                encrypted = rep.encrypted,
                                password_source = %rep.used_password_source.as_deref().unwrap_or("none"),
                                elapsed_ms = extract_elapsed_ms,
                                "Archive extracted"
                            );
                            unpack_actions.push(format!(
                                "Unpacked {:?}: {} file(s) (pw_source={:?})",
                                rep.format,
                                rep.extracted_files.len(),
                                rep.used_password_source
                            ));
                            if rep.collision_renames > 0 {
                                unpack_actions.push(format!(
                                    "Renamed {} colliding archive member(s)",
                                    rep.collision_renames
                                ));
                            }
                        }
                        ExtractOutcome::PartialCorrupt { report, reason } => {
                            for ef in &report.extracted_files {
                                if !ef.is_file() {
                                    return Err(NzbError::Storage(format!(
                                        "Extracted file disappeared during partial unpack: {}",
                                        ef.file_name()
                                            .map(|s| s.to_string_lossy().into_owned())
                                            .unwrap_or_else(|| "unknown".into())
                                    )));
                                }
                            }
                            extracted_any = true;
                            expected_extracted_files.extend(report.extracted_files.iter().cloned());
                            record_extract_password_meta(
                                &report,
                                &passwords,
                                job.password.as_deref(),
                                &mut script_ctx,
                            );
                            for src in &report.source_volumes {
                                archive_source_files.insert(src.clone());
                            }
                            for cf in &report.corrupt_files {
                                broken_output_files.insert(cf.clone());
                            }
                            let clean_reason = sanitize_error_paths_for_config(&reason, cfg);
                            tracing::warn!(
                                component = "unpack",
                                nzo_id = %job.nzo_id,
                                format = archive_format_label(Some(report.format)),
                                archive = %arch_name,
                                error = %clean_reason,
                                encrypted_policy = ?cfg.pause_on_pwrar,
                                keep_broken_archives = cfg.keep_broken_archives,
                                retained_files = report.extracted_files.len(),
                                broken_files = report.corrupt_files.len(),
                                elapsed_ms = extract_elapsed_ms,
                                "Archive extraction partially failed (keep_broken_archives)"
                            );
                            let warn_msg = format!(
                                "Unpack partial (keep_broken): {clean_reason}; retained {} file(s) ({} marked broken)",
                                report.extracted_files.len(),
                                report.corrupt_files.len()
                            );
                            partial_broken_reasons.push(clean_reason);
                            partial_broken_pp_status |= 2;
                            unpack_actions.push(warn_msg.clone());
                            if report.collision_renames > 0 {
                                unpack_actions.push(format!(
                                    "Renamed {} colliding archive member(s)",
                                    report.collision_renames
                                ));
                            }
                            let _ = store.record_warning("WARNING", &warn_msg);
                        }
                        ExtractOutcome::WrongPassword { .. } => {
                            let _ = std::fs::remove_dir_all(&unpack_staging);
                            script_ctx.encrypted = true;
                            tracing::warn!(
                                component = "unpack",
                                nzo_id = %job.nzo_id,
                                format = arch_fmt_label,
                                archive = %arch_name,
                                error = "wrong_or_missing_password",
                                candidates_tried = passwords.len(),
                                password_sources = %pw_sources,
                                encrypted_policy = ?cfg.pause_on_pwrar,
                                keep_broken_archives = cfg.keep_broken_archives,
                                retained_files = 0usize,
                                broken_files = 0usize,
                                elapsed_ms = extract_elapsed_ms,
                                "Archive extraction failed: password required or rejected"
                            );
                            let msg = if passwords.is_empty() {
                                "Unpacking failed, archive requires a password".to_string()
                            } else {
                                let sources: Vec<&str> =
                                    passwords.iter().map(|c| c.source.as_str()).collect();
                                format!(
                                    "Unpacking failed: decryption or integrity check failed (tried password sources: {})",
                                    sources.join(", ")
                                )
                            };
                            unpack_actions.push(msg.clone());
                            stages.push(StageLogEntry {
                                name: "Unpack".into(),
                                actions: unpack_actions,
                            });
                            return match cfg.pause_on_pwrar {
                                EncryptedArchivePolicy::Pause => Ok(PostProcResult::Paused {
                                    reason: msg,
                                    stages,
                                }),
                                EncryptedArchivePolicy::Abort | EncryptedArchivePolicy::Ignore => {
                                    job.fail_message = msg.clone();
                                    let script_log = maybe_run_pp_script(
                                        cfg,
                                        job,
                                        &job.work_dir,
                                        2,
                                        false,
                                        &[],
                                        primary_group,
                                        &script_ctx,
                                        faults,
                                    )
                                    .await;
                                    Ok(PostProcResult::Failed {
                                        reason: msg,
                                        stages,
                                        script_log,
                                    })
                                }
                            };
                        }
                        ExtractOutcome::Corrupt(err) => {
                            let _ = std::fs::remove_dir_all(&unpack_staging);
                            let msg = sanitize_error_paths_for_config(
                                &format!("Unpack failed: {err}"),
                                cfg,
                            );
                            tracing::error!(
                                component = "unpack",
                                nzo_id = %job.nzo_id,
                                format = arch_fmt_label,
                                archive = %arch_name,
                                error = %msg,
                                encrypted_policy = ?cfg.pause_on_pwrar,
                                keep_broken_archives = cfg.keep_broken_archives,
                                retained_files = 0usize,
                                broken_files = 0usize,
                                elapsed_ms = extract_elapsed_ms,
                                "Archive extraction failed"
                            );
                            unpack_actions.push(msg.clone());
                            stages.push(StageLogEntry {
                                name: "Unpack".into(),
                                actions: unpack_actions,
                            });
                            job.fail_message = msg.clone();
                            let script_log = maybe_run_pp_script(
                                cfg,
                                job,
                                &job.work_dir,
                                2,
                                false,
                                &[],
                                primary_group,
                                &script_ctx,
                                faults,
                            )
                            .await;
                            return Ok(PostProcResult::Failed {
                                reason: msg,
                                stages,
                                script_log,
                            });
                        }
                    }
                }
            }
        }

        // Nested PAR2 verification & repair inside `_UNPACK_` (before recursive unpack or publish).
        let mut processed_inner_par2_sets: HashSet<(PathBuf, [u8; 16])> = HashSet::new();
        if extracted_any && unpack_staging.exists() {
            match run_nested_par2_verify_and_repair(
                cfg,
                store,
                job,
                &unpack_staging,
                &mut processed_inner_par2_sets,
                &mut par2_verify_reports,
                &mut par2_repair_reports,
                &mut stages,
                &mut partial_broken_reasons,
                &mut partial_broken_pp_status,
                &mut broken_output_files,
                &cancel,
            )
            .await
            {
                Ok(NestedPar2Outcome::Ok(mutations)) => {
                    apply_nested_par2_mutations(&mut expected_extracted_files, mutations);
                }
                Ok(NestedPar2Outcome::Failed(msg)) => {
                    let _ = std::fs::remove_dir_all(&unpack_staging);
                    if !unpack_actions.is_empty() {
                        stages.push(StageLogEntry {
                            name: "Unpack".into(),
                            actions: unpack_actions,
                        });
                    }
                    job.fail_message = msg.clone();
                    let script_log = maybe_run_pp_script(
                        cfg,
                        job,
                        &job.work_dir,
                        1,
                        false,
                        &[],
                        primary_group,
                        &script_ctx,
                        faults,
                    )
                    .await;
                    return Ok(PostProcResult::Failed {
                        reason: msg,
                        stages,
                        script_log,
                    });
                }
                Err(NzbError::Cancelled) => {
                    let _ = std::fs::remove_dir_all(&unpack_staging);
                    return Err(NzbError::Cancelled);
                }
                Err(e) => return Err(e),
            }
        }

        // Recursive unpack of nested archives inside `_UNPACK_`
        if extracted_any && cfg.recursive_unpack && unpack_staging.exists() {
            let mut attempted_nested: HashSet<PathBuf> = HashSet::new();
            let mut rar_recovery_attempted_dirs: HashSet<PathBuf> = HashSet::new();
            for depth in 0..8 {
                let mut inner_files = collect_files_recursive(&unpack_staging)?;

                // Check if any nested directory needs pre-unpack RAR recovery (e.g., missing part01.rar + .rev
                // or corrupted .rar header with embedded RR).
                let mut nested_dirs: Vec<PathBuf> = inner_files
                    .iter()
                    .filter_map(|p| p.parent().map(Path::to_path_buf))
                    .collect();
                nested_dirs.sort();
                nested_dirs.dedup();
                let mut recovered_nested_pre = false;
                for ndir in nested_dirs {
                    if rar_recovery_attempted_dirs.contains(&ndir) {
                        continue;
                    }
                    let dir_files: Vec<PathBuf> = inner_files
                        .iter()
                        .filter(|p| p.parent() == Some(ndir.as_path()))
                        .cloned()
                        .collect();
                    let dir_eps = find_archive_entrypoints_with_passwords(&dir_files, &passwords);
                    if needs_pre_unpack_rar_recovery(&dir_files, &dir_eps) {
                        rar_recovery_attempted_dirs.insert(ndir.clone());
                        let rar_cands = collect_rar_candidates(&dir_files);
                        let rrep = match run_rar_recovery_in_dir(&ndir, rar_cands, &cancel).await {
                            Ok(r) => r,
                            Err(NzbError::Cancelled) => {
                                let _ = std::fs::remove_dir_all(&unpack_staging);
                                return Err(NzbError::Cancelled);
                            }
                            Err(e) => return Err(e),
                        };
                        if rrep.did_repair() {
                            recovered_nested_pre = true;
                            let sanitized: Vec<String> = rrep
                                .actions
                                .iter()
                                .map(|a| sanitize_error_paths_for_config(a, cfg))
                                .collect();
                            unpack_actions.extend(sanitized.iter().cloned());
                            stages.push(StageLogEntry {
                                name: "Repair".into(),
                                actions: sanitized,
                            });
                        }
                    }
                }
                if recovered_nested_pre {
                    inner_files = collect_files_recursive(&unpack_staging)?;
                }

                let nested: Vec<PathBuf> =
                    find_archive_entrypoints_with_passwords(&inner_files, &passwords)
                        .into_iter()
                        .filter(|p| attempted_nested.insert(p.clone()))
                        .collect();
                if nested.is_empty() {
                    break;
                }
                let pw_sources = summarize_password_sources(&passwords);
                tracing::info!(
                    component = "unpack",
                    nzo_id = %job.nzo_id,
                    depth = depth + 1,
                    sets = nested.len(),
                    archives = %summarize_archive_sets(&nested, &inner_files),
                    password_candidates = passwords.len(),
                    password_sources = %pw_sources,
                    "Nested archive sets discovered for recursive unpack"
                );
                let mut unpacked_round = false;
                for arch in nested {
                    if cancel.load(Ordering::Relaxed) {
                        let _ = std::fs::remove_dir_all(&unpack_staging);
                        return Err(NzbError::Cancelled);
                    }
                    let parent = arch.parent().unwrap_or(&unpack_staging).to_path_buf();
                    let arch_fmt = detect_archive_format(&arch);
                    let arch_fmt_label = archive_format_label(arch_fmt);
                    let arch_name = arch
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_else(|| arch.display().to_string());
                    let is_rar =
                        matches!(arch_fmt, Some(ArchiveFormat::Rar4 | ArchiveFormat::Rar5));
                    let extract_opts = ExtractOptions {
                        flat: cfg.flat_unpack,
                        keep_broken: cfg.keep_broken_archives,
                    };
                    let extract_start = Instant::now();
                    let mut outcome = match run_extract_in_blocking(
                        &arch,
                        &inner_files,
                        &parent,
                        extract_opts,
                        &passwords,
                        &cancel,
                    )
                    .await
                    {
                        Ok(o) => o,
                        Err(NzbError::Cancelled) => {
                            let _ = std::fs::remove_dir_all(&unpack_staging);
                            return Err(NzbError::Cancelled);
                        }
                        Err(e) => return Err(e),
                    };

                    if is_rar
                        && !rar_recovery_attempted_dirs.contains(&parent)
                        && matches!(
                            outcome,
                            ExtractOutcome::Corrupt(_) | ExtractOutcome::PartialCorrupt { .. }
                        )
                    {
                        rar_recovery_attempted_dirs.insert(parent.clone());
                        let dir_files: Vec<PathBuf> = inner_files
                            .iter()
                            .filter(|p| p.parent() == Some(parent.as_path()))
                            .cloned()
                            .collect();
                        let rar_cands = collect_rar_candidates(&dir_files);
                        tracing::info!(
                            component = "unpack",
                            nzo_id = %job.nzo_id,
                            trigger = "nested_corrupt_extract_retry",
                            depth = depth + 1,
                            archive = %arch_name,
                            rar_candidates = rar_cands.len(),
                            "Attempting nested RAR .rev/RR recovery after corrupt extraction"
                        );
                        let rrep = match run_rar_recovery_in_dir(&parent, rar_cands, &cancel).await
                        {
                            Ok(r) => r,
                            Err(NzbError::Cancelled) => {
                                let _ = std::fs::remove_dir_all(&unpack_staging);
                                return Err(NzbError::Cancelled);
                            }
                            Err(e) => return Err(e),
                        };
                        if rrep.did_repair() {
                            if let ExtractOutcome::PartialCorrupt { ref report, .. } = outcome {
                                for f in &report.extracted_files {
                                    let _ = std::fs::remove_file(f);
                                }
                            }
                            let sanitized: Vec<String> = rrep
                                .actions
                                .iter()
                                .map(|a| sanitize_error_paths_for_config(a, cfg))
                                .collect();
                            unpack_actions.extend(sanitized.iter().cloned());
                            stages.push(StageLogEntry {
                                name: "Repair".into(),
                                actions: sanitized,
                            });
                            inner_files = collect_files_recursive(&unpack_staging)?;
                            outcome = match run_extract_in_blocking(
                                &arch,
                                &inner_files,
                                &parent,
                                extract_opts,
                                &passwords,
                                &cancel,
                            )
                            .await
                            {
                                Ok(o) => o,
                                Err(NzbError::Cancelled) => {
                                    let _ = std::fs::remove_dir_all(&unpack_staging);
                                    return Err(NzbError::Cancelled);
                                }
                                Err(e) => return Err(e),
                            };
                        }
                    }

                    let extract_elapsed_ms = extract_start.elapsed().as_millis() as u64;
                    match outcome {
                        ExtractOutcome::Success(rep) => {
                            for ef in &rep.extracted_files {
                                if !ef.is_file() {
                                    return Err(NzbError::Storage(format!(
                                        "Nested extracted file disappeared during unpack: {}",
                                        ef.file_name()
                                            .map(|s| s.to_string_lossy().into_owned())
                                            .unwrap_or_else(|| "unknown".into())
                                    )));
                                }
                            }
                            unpacked_round = true;
                            let mut removed_inner_sources: HashSet<PathBuf> = HashSet::new();
                            for src in &rep.source_volumes {
                                insert_normalized_path(&mut removed_inner_sources, src.clone());
                            }
                            expected_extracted_files
                                .retain(|p| !path_matches_path_set(&removed_inner_sources, p));
                            for src in &rep.source_volumes {
                                let _ = std::fs::remove_file(src);
                            }
                            expected_extracted_files.extend(rep.extracted_files.iter().cloned());
                            let extracted_bytes: u64 = rep
                                .extracted_files
                                .iter()
                                .filter_map(|p| std::fs::metadata(p).ok().map(|m| m.len()))
                                .sum();
                            let nested_archives = find_archive_entrypoints_with_passwords(
                                &rep.extracted_files,
                                &passwords,
                            )
                            .len();
                            tracing::info!(
                                component = "unpack",
                                nzo_id = %job.nzo_id,
                                depth = depth + 1,
                                format = archive_format_label(Some(rep.format)),
                                archive = %arch_name,
                                volumes = rep.source_volumes.len(),
                                extracted_files = rep.extracted_files.len(),
                                extracted_bytes,
                                nested_archives,
                                collision_renames = rep.collision_renames,
                                encrypted = rep.encrypted,
                                password_source = %rep.used_password_source.as_deref().unwrap_or("none"),
                                elapsed_ms = extract_elapsed_ms,
                                "Nested archive extracted"
                            );
                            unpack_actions.push(format!(
                                "Recursive unpack depth {}: {} file(s)",
                                depth + 1,
                                rep.extracted_files.len()
                            ));
                            if rep.collision_renames > 0 {
                                unpack_actions.push(format!(
                                    "Renamed {} colliding archive member(s)",
                                    rep.collision_renames
                                ));
                            }
                        }
                        ExtractOutcome::PartialCorrupt { report, reason } => {
                            for ef in &report.extracted_files {
                                if !ef.is_file() {
                                    return Err(NzbError::Storage(format!(
                                        "Nested extracted file disappeared during partial unpack: {}",
                                        ef.file_name()
                                            .map(|s| s.to_string_lossy().into_owned())
                                            .unwrap_or_else(|| "unknown".into())
                                    )));
                                }
                            }
                            unpacked_round = true;
                            let mut removed_inner_sources: HashSet<PathBuf> = HashSet::new();
                            for src in &report.source_volumes {
                                insert_normalized_path(&mut removed_inner_sources, src.clone());
                            }
                            expected_extracted_files
                                .retain(|p| !path_matches_path_set(&removed_inner_sources, p));
                            for src in &report.source_volumes {
                                let _ = std::fs::remove_file(src);
                            }
                            expected_extracted_files.extend(report.extracted_files.iter().cloned());
                            for cf in &report.corrupt_files {
                                broken_output_files.insert(cf.clone());
                            }
                            let clean_reason = sanitize_error_paths_for_config(&reason, cfg);
                            tracing::warn!(
                                component = "unpack",
                                nzo_id = %job.nzo_id,
                                depth = depth + 1,
                                format = archive_format_label(Some(report.format)),
                                archive = %arch_name,
                                error = %clean_reason,
                                encrypted_policy = ?cfg.pause_on_pwrar,
                                keep_broken_archives = cfg.keep_broken_archives,
                                retained_files = report.extracted_files.len(),
                                broken_files = report.corrupt_files.len(),
                                elapsed_ms = extract_elapsed_ms,
                                "Nested archive extraction partially failed (keep_broken_archives)"
                            );
                            let warn_msg = format!(
                                "Recursive unpack depth {} partial (keep_broken): {clean_reason}; retained {} file(s) ({} marked broken)",
                                depth + 1,
                                report.extracted_files.len(),
                                report.corrupt_files.len()
                            );
                            partial_broken_reasons.push(clean_reason);
                            partial_broken_pp_status |= 2;
                            unpack_actions.push(warn_msg.clone());
                            if report.collision_renames > 0 {
                                unpack_actions.push(format!(
                                    "Renamed {} colliding archive member(s)",
                                    report.collision_renames
                                ));
                            }
                            let _ = store.record_warning("WARNING", &warn_msg);
                        }
                        ExtractOutcome::Corrupt(err) if cfg.keep_broken_archives => {
                            let clean_err = sanitize_error_paths_for_config(&err, cfg);
                            tracing::warn!(
                                component = "unpack",
                                nzo_id = %job.nzo_id,
                                depth = depth + 1,
                                format = arch_fmt_label,
                                archive = %arch_name,
                                error = %clean_err,
                                encrypted_policy = ?cfg.pause_on_pwrar,
                                keep_broken_archives = cfg.keep_broken_archives,
                                retained_files = 0usize,
                                broken_files = 1usize,
                                elapsed_ms = extract_elapsed_ms,
                                "Nested archive corrupt; continuing due to keep_broken_archives"
                            );
                            let warn_msg = format!(
                                "Recursive unpack depth {} corrupt (keep_broken): {clean_err}",
                                depth + 1
                            );
                            partial_broken_reasons.push(clean_err);
                            partial_broken_pp_status |= 2;
                            broken_output_files.insert(arch.clone());
                            unpack_actions.push(warn_msg.clone());
                            let _ = store.record_warning("WARNING", &warn_msg);
                        }
                        ExtractOutcome::WrongPassword { .. } => {
                            let _ = std::fs::remove_dir_all(&unpack_staging);
                            script_ctx.encrypted = true;
                            tracing::warn!(
                                component = "unpack",
                                nzo_id = %job.nzo_id,
                                depth = depth + 1,
                                format = arch_fmt_label,
                                archive = %arch_name,
                                error = "wrong_or_missing_password",
                                candidates_tried = passwords.len(),
                                password_sources = %pw_sources,
                                encrypted_policy = ?cfg.pause_on_pwrar,
                                keep_broken_archives = cfg.keep_broken_archives,
                                retained_files = 0usize,
                                broken_files = 0usize,
                                elapsed_ms = extract_elapsed_ms,
                                "Nested archive extraction failed: password required or rejected"
                            );
                            let msg = if passwords.is_empty() {
                                format!(
                                    "Recursive unpack depth {} failed, archive requires a password",
                                    depth + 1
                                )
                            } else {
                                let sources: Vec<&str> =
                                    passwords.iter().map(|c| c.source.as_str()).collect();
                                format!(
                                    "Recursive unpack depth {} failed: decryption or integrity check failed (tried password sources: {})",
                                    depth + 1,
                                    sources.join(", ")
                                )
                            };
                            unpack_actions.push(msg.clone());
                            stages.push(StageLogEntry {
                                name: "Unpack".into(),
                                actions: unpack_actions,
                            });
                            return match cfg.pause_on_pwrar {
                                EncryptedArchivePolicy::Pause => {
                                    if used_direct_unpack {
                                        if let Ok(files) = list_non_meta_files(&job.work_dir) {
                                            if !files.is_empty() {
                                                persist_postproc_checkpoint(
                                                    store,
                                                    &job.nzo_id,
                                                    &job.work_dir,
                                                    "unpack",
                                                    verified_ok,
                                                    &files,
                                                )
                                                .await;
                                            }
                                        }
                                    }
                                    Ok(PostProcResult::Paused {
                                        reason: msg,
                                        stages,
                                    })
                                }
                                EncryptedArchivePolicy::Abort | EncryptedArchivePolicy::Ignore => {
                                    job.fail_message = msg.clone();
                                    let script_log = maybe_run_pp_script(
                                        cfg,
                                        job,
                                        &job.work_dir,
                                        2,
                                        false,
                                        &[],
                                        primary_group,
                                        &script_ctx,
                                        faults,
                                    )
                                    .await;
                                    Ok(PostProcResult::Failed {
                                        reason: msg,
                                        stages,
                                        script_log,
                                    })
                                }
                            };
                        }
                        ExtractOutcome::Corrupt(err) => {
                            let _ = std::fs::remove_dir_all(&unpack_staging);
                            let clean_err = sanitize_error_paths_for_config(&err, cfg);
                            tracing::error!(
                                component = "unpack",
                                nzo_id = %job.nzo_id,
                                depth = depth + 1,
                                format = arch_fmt_label,
                                archive = %arch_name,
                                error = %clean_err,
                                encrypted_policy = ?cfg.pause_on_pwrar,
                                keep_broken_archives = cfg.keep_broken_archives,
                                retained_files = 0usize,
                                broken_files = 0usize,
                                elapsed_ms = extract_elapsed_ms,
                                "Nested archive extraction failed"
                            );
                            let reason =
                                format!("Recursive unpack depth {} failed: {clean_err}", depth + 1);
                            unpack_actions.push(reason.clone());
                            stages.push(StageLogEntry {
                                name: "Unpack".into(),
                                actions: unpack_actions,
                            });
                            job.fail_message = reason.clone();
                            let script_log = maybe_run_pp_script(
                                cfg,
                                job,
                                &job.work_dir,
                                2,
                                false,
                                &[],
                                primary_group,
                                &script_ctx,
                                faults,
                            )
                            .await;
                            return Ok(PostProcResult::Failed {
                                reason,
                                stages,
                                script_log,
                            });
                        }
                    }
                }
                if !unpacked_round {
                    break;
                }

                // Verify and repair any newly extracted inner PAR2 sets before the next unpack depth.
                match run_nested_par2_verify_and_repair(
                    cfg,
                    store,
                    job,
                    &unpack_staging,
                    &mut processed_inner_par2_sets,
                    &mut par2_verify_reports,
                    &mut par2_repair_reports,
                    &mut stages,
                    &mut partial_broken_reasons,
                    &mut partial_broken_pp_status,
                    &mut broken_output_files,
                    &cancel,
                )
                .await
                {
                    Ok(NestedPar2Outcome::Ok(mutations)) => {
                        apply_nested_par2_mutations(&mut expected_extracted_files, mutations);
                    }
                    Ok(NestedPar2Outcome::Failed(msg)) => {
                        let _ = std::fs::remove_dir_all(&unpack_staging);
                        if !unpack_actions.is_empty() {
                            stages.push(StageLogEntry {
                                name: "Unpack".into(),
                                actions: unpack_actions,
                            });
                        }
                        job.fail_message = msg.clone();
                        let script_log = maybe_run_pp_script(
                            cfg,
                            job,
                            &job.work_dir,
                            1,
                            false,
                            &[],
                            primary_group,
                            &script_ctx,
                            faults,
                        )
                        .await;
                        return Ok(PostProcResult::Failed {
                            reason: msg,
                            stages,
                            script_log,
                        });
                    }
                    Err(NzbError::Cancelled) => {
                        let _ = std::fs::remove_dir_all(&unpack_staging);
                        return Err(NzbError::Cancelled);
                    }
                    Err(e) => return Err(e),
                }
            }
        }

        if !unpack_actions.is_empty() {
            stages.push(StageLogEntry {
                name: "Unpack".into(),
                actions: unpack_actions,
            });
        }
    }

    // Completeness Gate (runs at ALL `pp_level`s, including `PostProcessLevel::Download`):
    // refuse to publish any downloaded non-PAR2 file that suffered missing/failed articles or
    // incomplete assembly unless it was verified/repaired by PAR2, unpacked cleanly (e.g. RAR
    // RR/.rev), explicitly ignored via `quick_check_ext_ignore`, recovered via a content-verified
    // intact duplicate sibling (at `pp_level >= Repair`), or already accounted for under
    // `keep_broken_archives`.
    'completeness_gate: {
        let allow_dup_cleanup = job.pp_level.as_i32() >= PostProcessLevel::Repair.as_i32();
        let job_files = store.get_job_files(&job.nzo_id)?;
        let mut incomplete_candidates = Vec::new();
        for f in &job_files {
            if f.deleted || f.is_par2 || f.is_par2_recovery {
                continue;
            }
            if is_rar_rev_file(Path::new(&f.filename)) {
                continue;
            }
            let segs = store.get_file_segments(&job.nzo_id, f.file_index)?;
            let incomplete_segs = count_incomplete_segments(&segs);
            let incomplete_assembly =
                incomplete_segs == 0 && file_has_incomplete_assembly(f, &segs);
            if incomplete_segs == 0 && !incomplete_assembly {
                continue;
            }
            incomplete_candidates.push((f, segs, incomplete_segs, incomplete_assembly));
        }
        if incomplete_candidates.is_empty() {
            break 'completeness_gate;
        }

        if !allow_dup_cleanup {
            // Step 1 (`pp_level >= Repair`) did not run, so detect obfuscated on-disk PAR2
            // files here using the same intact-prefix guard as Step 1 and download checkpointing.
            let intact_prefix_paths = collect_intact_prefix_paths_for_files(
                store,
                &job.nzo_id,
                &job.work_dir,
                &job_files,
                true,
            );
            let work_dir_scan = job.work_dir.clone();
            let span = tracing::Span::current();
            let detected = tokio::task::spawn_blocking(move || {
                let _enter = span.enter();
                find_par2_files_with_intact(&work_dir_scan, &intact_prefix_paths)
            })
            .await
            .map_err(|e| NzbError::Par2(format!("PAR2 detection task failed: {e}")))??;
            for p in detected {
                insert_normalized_path(&mut par2_detected_paths, p);
            }
        }

        let non_par2_data_count = job_files
            .iter()
            .filter(|f| {
                if f.deleted
                    || f.is_par2
                    || f.is_par2_recovery
                    || is_rar_rev_file(Path::new(&f.filename))
                    || is_quick_check_ignored_file(&f.filename, &cfg.quick_check_ext_ignore)
                {
                    return false;
                }
                let p = job.work_dir.join(&f.filename);
                !(path_matches_path_set(&par2_detected_paths, &p)
                    && !path_matches_path_set(&claimed_protected_paths, &p))
            })
            .count();
        let active_covered_job_file_names: HashSet<String> = job_files
            .iter()
            .filter(|f| {
                !f.deleted
                    && path_matches_path_set(&par2_covered_paths, &job.work_dir.join(&f.filename))
            })
            .map(|f| f.filename.replace('\\', "/").to_lowercase())
            .collect();
        let mut remaining_reconstructed_specs: Vec<(String, u64)> =
            par2_reconstructed_from_scratch_specs
                .iter()
                .filter(|(name, _)| {
                    !active_covered_job_file_names.contains(&name.replace('\\', "/").to_lowercase())
                })
                .cloned()
                .collect();
        let mut remaining_obf_index_caps = missing_obf_index_max_bytes.clone();
        remaining_obf_index_caps.sort_unstable();

        let mut intact_siblings_by_base: Option<HashMap<String, Vec<IntactSiblingCandidate>>> =
            None;
        let mut reserved_replacement_sources: HashSet<PathBuf> = HashSet::new();
        let mut verified_damaged_duplicates: Vec<VerifiedDamagedDuplicate> = Vec::new();
        let mut verified_primary_replacements: Vec<VerifiedPrimaryReplacement> = Vec::new();
        let mut uncovered_incomplete_files: Vec<String> = Vec::new();
        for (f, segs, incomplete_segs, incomplete_assembly) in incomplete_candidates {
            let fpath = job.work_dir.join(&f.filename);
            let in_archive_sources = path_matches_path_set(&archive_source_files, &fpath);
            if path_matches_path_set(&par2_covered_paths, &fpath)
                || path_matches_path_set(&rar_repaired_paths, &fpath)
                || (in_archive_sources && job.pp_level != PostProcessLevel::Unpack)
                || path_matches_path_set(&broken_output_files, &fpath)
                || path_matches_path_set(&par2_broken_covered_paths, &fpath)
            {
                continue;
            }
            if is_quick_check_ignored_file(&f.filename, &cfg.quick_check_ext_ignore)
                && non_par2_data_count > 0
            {
                continue;
            }
            if fpath.is_file() {
                // Obfuscated PAR2 files on disk (lacking `.par2` extension in the NZB, e.g.
                // zero-prefixed extensionless recovery volumes) are excluded unless claimed as a
                // protected data target.
                if path_matches_path_set(&par2_detected_paths, &fpath)
                    && !path_matches_path_set(&claimed_protected_paths, &fpath)
                {
                    continue;
                }
                // At `pp_level >= Repair`, recover damaged duplicate copies when a verified
                // intact sibling (either PAR2/RAR-covered OR a 100% completed intact download)
                // exists in the same dedup group and content-matches byte-for-byte on every
                // verified segment (with non-zero verified bytes):
                // - Case A (`f` is dedup-suffixed, e.g. `x.1.bin` damaged, `x.bin` or `x.2.bin`
                //   intact): schedule removal of the redundant damaged copy.
                // - Case B (`f` is unsuffixed primary, e.g. `x.bin` damaged, `x.1.bin` intact):
                //   schedule atomic replacement of damaged `f` with the intact sibling.
                if allow_dup_cleanup {
                    if intact_siblings_by_base.is_none() {
                        intact_siblings_by_base = Some(collect_intact_sibling_candidates(
                            store,
                            &job.nzo_id,
                            &job.work_dir,
                            &job_files,
                            &par2_covered_paths,
                            &rar_repaired_paths,
                            &broken_output_files,
                            &par2_broken_covered_paths,
                            &par2_detected_paths,
                            &claimed_protected_paths,
                        )?);
                    }
                    let siblings_map = intact_siblings_by_base
                        .as_ref()
                        .expect("intact_siblings_by_base initialized above");
                    let f_stripped = strip_dedup_filename_suffix(&f.filename);
                    let f_exact_lower = f.filename.replace('\\', "/").to_lowercase();
                    let f_base_key = dedup_base_key(&f.filename);
                    let f_leaf_lower = Path::new(&f.filename)
                        .file_name()
                        .map(|s| s.to_string_lossy().to_lowercase())
                        .unwrap_or_else(|| f_exact_lower.clone());

                    let candidates =
                        lookup_intact_siblings(siblings_map, &f_base_key, &f_exact_lower);

                    let mut matched_recovery = false;
                    for cand in candidates {
                        if paths_refer_to_same_file(&fpath, &cand.path) {
                            continue;
                        }
                        let cand_is_suffixed_child_of_f =
                            strip_dedup_filename_suffix(&cand.filename).is_some_and(|b| {
                                b.replace('\\', "/").to_lowercase() == f_exact_lower
                            });
                        let is_case_b_replace = f_stripped.is_none() || cand_is_suffixed_child_of_f;

                        if is_case_b_replace
                            && path_matches_path_set(&reserved_replacement_sources, &cand.path)
                        {
                            continue;
                        }

                        let sfv_confirms_cand = sfv_verified_siblings
                            .get(&f_leaf_lower)
                            .is_some_and(|p| paths_refer_to_same_file(p, &cand.path));

                        let dup_p = fpath.clone();
                        let ref_p = cand.path.clone();
                        let actual_total = f.actual_total_size;
                        let segs_c = segs.clone();
                        let span = tracing::Span::current();
                        let is_dup = tokio::task::spawn_blocking(move || {
                            let _enter = span.enter();
                            is_content_verified_duplicate_of_base_with_zero_opt(
                                &dup_p,
                                &ref_p,
                                actual_total,
                                &segs_c,
                                sfv_confirms_cand,
                            )
                        })
                        .await
                        .unwrap_or(false);
                        if is_dup {
                            if is_case_b_replace {
                                insert_normalized_path(
                                    &mut reserved_replacement_sources,
                                    cand.path.clone(),
                                );
                                verified_primary_replacements.push(VerifiedPrimaryReplacement {
                                    damaged_name: f.filename.clone(),
                                    damaged_file_index: f.file_index,
                                    damaged_path: fpath.clone(),
                                    ref_name: cand.filename.clone(),
                                    ref_file_index: cand.file_index,
                                    ref_path: cand.path.clone(),
                                    incomplete_segs,
                                    total_segs: segs.len(),
                                    ref_is_par2: cand.is_par2_covered,
                                });
                            } else {
                                verified_damaged_duplicates.push(VerifiedDamagedDuplicate {
                                    dup_name: f.filename.clone(),
                                    dup_file_index: f.file_index,
                                    ref_name: cand.filename.clone(),
                                    dup_path: fpath.clone(),
                                    incomplete_segs,
                                    total_segs: segs.len(),
                                    ref_is_par2: cand.is_par2_covered,
                                });
                            }
                            matched_recovery = true;
                            break;
                        }
                    }
                    if matched_recovery {
                        continue;
                    }
                }
            } else if !fpath.exists() && allow_dup_cleanup {
                let f_stripped = strip_dedup_filename_suffix(&f.filename);
                let f_exact_lower = f.filename.replace('\\', "/").to_lowercase();
                let f_base_key = dedup_base_key(&f.filename);
                let f_leaf_lower = Path::new(&f.filename)
                    .file_name()
                    .map(|s| s.to_string_lossy().to_lowercase())
                    .unwrap_or_else(|| f_exact_lower.clone());

                // Priority 1: SFV-confirmed absent primary (e.g. `v_dm_miss`, `v_miss@R/U/X`,
                // `v_case_miss`, `v_sub_miss`) — replace absent primary with the SFV-verified
                // intact dedup sibling so canonical filenames are published cleanly.
                if let Some(sfv_sib_path) = sfv_verified_siblings.get(&f_leaf_lower) {
                    if intact_siblings_by_base.is_none() {
                        intact_siblings_by_base = Some(collect_intact_sibling_candidates(
                            store,
                            &job.nzo_id,
                            &job.work_dir,
                            &job_files,
                            &par2_covered_paths,
                            &rar_repaired_paths,
                            &broken_output_files,
                            &par2_broken_covered_paths,
                            &par2_detected_paths,
                            &claimed_protected_paths,
                        )?);
                    }
                    let siblings_map = intact_siblings_by_base
                        .as_ref()
                        .expect("intact_siblings_by_base initialized above");
                    let candidates =
                        lookup_intact_siblings(siblings_map, &f_base_key, &f_exact_lower);
                    let mut matched_sfv_sibling = false;
                    for cand in candidates {
                        if !paths_refer_to_same_file(&cand.path, sfv_sib_path)
                            || path_matches_path_set(&reserved_replacement_sources, &cand.path)
                        {
                            continue;
                        }
                        let cand_is_suffixed_child_of_f =
                            strip_dedup_filename_suffix(&cand.filename).is_some_and(|b| {
                                b.replace('\\', "/").to_lowercase() == f_exact_lower
                            });
                        if f_stripped.is_none() || cand_is_suffixed_child_of_f {
                            insert_normalized_path(
                                &mut reserved_replacement_sources,
                                cand.path.clone(),
                            );
                            verified_primary_replacements.push(VerifiedPrimaryReplacement {
                                damaged_name: f.filename.clone(),
                                damaged_file_index: f.file_index,
                                damaged_path: fpath.clone(),
                                ref_name: cand.filename.clone(),
                                ref_file_index: cand.file_index,
                                ref_path: cand.path.clone(),
                                incomplete_segs,
                                total_segs: segs.len(),
                                ref_is_par2: cand.is_par2_covered,
                            });
                            matched_sfv_sibling = true;
                            break;
                        }
                    }
                    if matched_sfv_sibling {
                        continue;
                    }
                }

                // Priority 2: Multi-volume extracted archive dedup sibling.
                if is_absent_multivolume_archive_dedup_sibling(
                    &job.work_dir,
                    &f.filename,
                    &archive_source_files,
                ) {
                    if job.pp_level == PostProcessLevel::Unpack && f_stripped.is_none() {
                        if intact_siblings_by_base.is_none() {
                            intact_siblings_by_base = Some(collect_intact_sibling_candidates(
                                store,
                                &job.nzo_id,
                                &job.work_dir,
                                &job_files,
                                &par2_covered_paths,
                                &rar_repaired_paths,
                                &broken_output_files,
                                &par2_broken_covered_paths,
                                &par2_detected_paths,
                                &claimed_protected_paths,
                            )?);
                        }
                        let siblings_map = intact_siblings_by_base
                            .as_ref()
                            .expect("intact_siblings_by_base initialized above");
                        let candidates =
                            lookup_intact_siblings(siblings_map, &f_base_key, &f_exact_lower);
                        let mut scheduled_rename = false;
                        for cand in candidates {
                            if !path_matches_path_set(&archive_source_files, &cand.path)
                                || path_matches_path_set(&reserved_replacement_sources, &cand.path)
                            {
                                continue;
                            }
                            let cand_is_suffixed_child_of_f =
                                strip_dedup_filename_suffix(&cand.filename).is_some_and(|b| {
                                    b.replace('\\', "/").to_lowercase() == f_exact_lower
                                });
                            if cand_is_suffixed_child_of_f {
                                insert_normalized_path(
                                    &mut reserved_replacement_sources,
                                    cand.path.clone(),
                                );
                                verified_primary_replacements.push(VerifiedPrimaryReplacement {
                                    damaged_name: f.filename.clone(),
                                    damaged_file_index: f.file_index,
                                    damaged_path: fpath.clone(),
                                    ref_name: cand.filename.clone(),
                                    ref_file_index: cand.file_index,
                                    ref_path: cand.path.clone(),
                                    incomplete_segs,
                                    total_segs: segs.len(),
                                    ref_is_par2: cand.is_par2_covered,
                                });
                                scheduled_rename = true;
                                break;
                            }
                        }
                        if scheduled_rename {
                            continue;
                        }
                    }
                    tracing::info!(
                        component = "postproc",
                        nzo_id = %job.nzo_id,
                        file = %f.filename,
                        incomplete_segs,
                        total_segs = segs.len(),
                        "Exempted absent multi-volume archive dedup sibling replaced by extracted volume"
                    );
                    continue;
                }
                if verified_ok && !par2_verify_reports.is_empty() {
                    // Absent file reconstructed from scratch under its canonical PAR2 filename using
                    // recovery blocks (requires matching name or extensionless obfuscated name AND
                    // realistic yEnc wire-size compatibility).
                    if consume_matching_reconstructed_spec(
                        &mut remaining_reconstructed_specs,
                        &f.filename,
                        f.declared_bytes,
                        segs.len(),
                    ) {
                        continue;
                    }
                    // Absent extensionless obfuscated PAR2 index file for an obfuscated PAR2 set that
                    // had no on-disk index-only PAR2 file (bounded per-set by estimated index size).
                    if Path::new(&f.filename).extension().is_none() {
                        if let Some(idx) = remaining_obf_index_caps
                            .iter()
                            .position(|&cap| f.declared_bytes <= cap)
                        {
                            remaining_obf_index_caps.remove(idx);
                            continue;
                        }
                    }
                }
            }

            if in_archive_sources {
                continue;
            }
            if incomplete_segs > 0 {
                uncovered_incomplete_files.push(format!(
                    "{} ({}/{} segments missing)",
                    f.filename,
                    incomplete_segs,
                    segs.len()
                ));
            } else if incomplete_assembly {
                uncovered_incomplete_files.push(format!(
                    "{} (incomplete assembly / missing NZB segment)",
                    f.filename
                ));
            }
        }

        if allow_dup_cleanup
            && uncovered_incomplete_files.is_empty()
            && (!verified_damaged_duplicates.is_empty()
                || !verified_primary_replacements.is_empty())
        {
            let mut gate_cleanup_actions: Vec<String> = Vec::new();
            // Execute all Case A removals BEFORE Case B renames so any intact sibling scheduled
            // for primary replacement remains untouched on disk until all removals succeed.
            for dup in verified_damaged_duplicates {
                match std::fs::remove_file(&dup.dup_path) {
                    Ok(()) => {
                        let _ = store.mark_job_file_deleted(&job.nzo_id, dup.dup_file_index);
                        tracing::info!(
                            component = "postproc",
                            nzo_id = %job.nzo_id,
                            duplicate = %dup.dup_name,
                            base = %dup.ref_name,
                            ref_is_par2 = dup.ref_is_par2,
                            incomplete_segs = dup.incomplete_segs,
                            total_segs = dup.total_segs,
                            "Removed damaged duplicate copy of verified intact file"
                        );
                        let action = if dup.incomplete_segs > 0 {
                            if dup.ref_is_par2 {
                                format!(
                                    "Removed damaged duplicate '{}' (verified copy of PAR2-covered '{}')",
                                    dup.dup_name, dup.ref_name
                                )
                            } else {
                                format!(
                                    "Removed damaged duplicate '{}' (verified copy of intact '{}')",
                                    dup.dup_name, dup.ref_name
                                )
                            }
                        } else {
                            format!(
                                "Removed damaged duplicate '{}' (incomplete assembly / missing NZB segment; verified base '{}')",
                                dup.dup_name, dup.ref_name
                            )
                        };
                        gate_cleanup_actions.push(action);
                    }
                    Err(e) => {
                        tracing::warn!(
                            component = "postproc",
                            nzo_id = %job.nzo_id,
                            duplicate = %dup.dup_name,
                            base = %dup.ref_name,
                            error = %e,
                            "Failed to remove damaged duplicate copy of verified intact file"
                        );
                        if dup.incomplete_segs > 0 {
                            uncovered_incomplete_files.push(format!(
                                "{} ({}/{} segments missing)",
                                dup.dup_name, dup.incomplete_segs, dup.total_segs
                            ));
                        } else {
                            uncovered_incomplete_files.push(format!(
                                "{} (incomplete assembly / missing NZB segment)",
                                dup.dup_name
                            ));
                        }
                    }
                }
            }
            if uncovered_incomplete_files.is_empty() {
                for rep in verified_primary_replacements {
                    let ref_was_archive =
                        path_matches_path_set(&archive_source_files, &rep.ref_path);
                    let ref_was_claimed =
                        path_matches_path_set(&claimed_protected_paths, &rep.ref_path);
                    let ref_was_par2 = path_matches_path_set(&par2_covered_paths, &rep.ref_path);
                    match std::fs::rename(&rep.ref_path, &rep.damaged_path) {
                        Ok(()) => {
                            let _ =
                                store.mark_job_file_deleted(&job.nzo_id, rep.damaged_file_index);
                            if rep.ref_file_index.is_some() {
                                let _ = store.rename_job_file(
                                    &job.nzo_id,
                                    &rep.ref_name,
                                    &rep.damaged_name,
                                );
                            }
                            if ref_was_archive {
                                insert_normalized_path(
                                    &mut archive_source_files,
                                    rep.damaged_path.clone(),
                                );
                            }
                            if ref_was_claimed {
                                insert_normalized_path(
                                    &mut claimed_protected_paths,
                                    rep.damaged_path.clone(),
                                );
                            }
                            if ref_was_par2 {
                                insert_normalized_path(
                                    &mut par2_covered_paths,
                                    rep.damaged_path.clone(),
                                );
                            }
                            tracing::info!(
                                component = "postproc",
                                nzo_id = %job.nzo_id,
                                damaged = %rep.damaged_name,
                                replacement = %rep.ref_name,
                                ref_is_par2 = rep.ref_is_par2,
                                incomplete_segs = rep.incomplete_segs,
                                total_segs = rep.total_segs,
                                "Replaced damaged primary file with verified intact duplicate"
                            );
                            let action = if rep.incomplete_segs > 0 {
                                format!(
                                    "Replaced damaged '{}' with verified intact duplicate '{}'",
                                    rep.damaged_name, rep.ref_name
                                )
                            } else {
                                format!(
                                    "Replaced damaged '{}' (incomplete assembly / missing NZB segment) with verified intact duplicate '{}'",
                                    rep.damaged_name, rep.ref_name
                                )
                            };
                            gate_cleanup_actions.push(action);
                        }
                        Err(e) => {
                            tracing::warn!(
                                component = "postproc",
                                nzo_id = %job.nzo_id,
                                damaged = %rep.damaged_name,
                                replacement = %rep.ref_name,
                                error = %e,
                                "Failed to replace damaged primary file with verified intact duplicate"
                            );
                            if rep.incomplete_segs > 0 {
                                uncovered_incomplete_files.push(format!(
                                    "{} ({}/{} segments missing)",
                                    rep.damaged_name, rep.incomplete_segs, rep.total_segs
                                ));
                            } else {
                                uncovered_incomplete_files.push(format!(
                                    "{} (incomplete assembly / missing NZB segment)",
                                    rep.damaged_name
                                ));
                            }
                        }
                    }
                }
            }
            if !gate_cleanup_actions.is_empty() {
                append_repair_stage_actions(&mut stages, gate_cleanup_actions);
            }
        }

        if !uncovered_incomplete_files.is_empty() {
            let _ = std::fs::remove_dir_all(&unpack_staging);
            let reason = format!(
                "Download failed - Not on your server(s): incomplete file(s) not covered by PAR2: {}",
                format_capped_list(&uncovered_incomplete_files, 15)
            );
            tracing::warn!(
                component = "postproc",
                nzo_id = %job.nzo_id,
                incomplete_files = uncovered_incomplete_files.len(),
                files = %format_capped_list(&uncovered_incomplete_files, 15),
                "Failing job before publish due to incomplete file(s) not covered by PAR2 or archive repair"
            );
            stages.push(StageLogEntry {
                name: "Verify".into(),
                actions: vec![reason.clone()],
            });
            job.fail_message = reason.clone();
            let script_log = maybe_run_pp_script(
                cfg,
                job,
                &job.work_dir,
                1,
                false,
                &[],
                primary_group,
                &script_ctx,
                faults,
            )
            .await;
            return Ok(PostProcResult::Failed {
                reason,
                stages,
                script_log,
            });
        }
    }

    // Step 3: Assemble staging output directory (respecting Level 2 keep archives vs Level 3 delete archives/par2)
    let local_publish_staging = job.work_dir.join(format!("_PUBLISH_{}", job.nzo_id));
    if local_publish_staging.exists() {
        let _ = std::fs::remove_dir_all(&local_publish_staging);
    }
    let mut publish_on_target_fs = false;
    let publish_staging = if unpack_on_target_fs && extracted_any {
        if let Some(remote_publish) = try_prepare_target_fs_publish_staging(cfg, job) {
            remote_staging_guard.track(remote_publish.clone());
            publish_on_target_fs = true;
            remote_publish
        } else {
            std::fs::create_dir_all(&local_publish_staging)?;
            local_publish_staging
        }
    } else {
        std::fs::create_dir_all(&local_publish_staging)?;
        local_publish_staging
    };

    // Gather files to publish alongside their source root so relative subdirectory structure
    // is preserved whenever `flat_unpack == false`.
    let mut candidate_files: Vec<(PathBuf, PathBuf)> = Vec::new();
    if extracted_any {
        if !unpack_staging.is_dir() {
            return Err(NzbError::Storage(
                "Unpack staging directory disappeared before publish".into(),
            ));
        }
        for ef in &expected_extracted_files {
            if job.pp_level.as_i32() >= PostProcessLevel::Unpack.as_i32() && is_rar_rev_file(ef) {
                continue;
            }
            if !ef.is_file() {
                return Err(NzbError::Storage(format!(
                    "Extracted file disappeared from unpack staging before publish: {}",
                    ef.file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "unknown".into())
                )));
            }
        }
        for f in collect_files_recursive(&unpack_staging)? {
            if job.pp_level.as_i32() >= PostProcessLevel::Unpack.as_i32() && is_rar_rev_file(&f) {
                continue;
            }
            candidate_files.push((unpack_staging.clone(), f));
        }
    }

    let intact_downloaded_paths =
        collect_intact_prefix_paths(store, &job.nzo_id, &job.work_dir, true);
    let archive_source_index = PathMatchIndex::from_set(&archive_source_files);
    let work_files = list_non_meta_files(&job.work_dir)?;
    for f in work_files {
        let is_par2 = !claimed_protected_paths.contains(&f)
            && if intact_downloaded_paths.contains(&f) {
                fs_ops::is_primary_par2_file_path(&f)
            } else {
                fs_ops::is_par2_file_path(&f)
            };
        let is_rev = is_rar_rev_file(&f);
        let is_archive = archive_source_index.contains(&f);

        if job.pp_level == PostProcessLevel::Delete {
            if is_par2 || is_rev || is_archive {
                continue;
            }
        } else if job.pp_level == PostProcessLevel::Unpack {
            // Keep source archives in Level 2
            if is_par2 || is_rev {
                continue;
            }
        }
        candidate_files.push((job.work_dir.clone(), f));
    }

    // Unwrap redundant single top-level wrapper directory (e.g. `Release.Name/ep.bin` -> `ep.bin`,
    // `Film/VIDEO_TS/...` -> `VIDEO_TS/...`) when `!cfg.flat_unpack`.
    if !cfg.flat_unpack {
        unwrap_single_wrapper_dir(&mut candidate_files);
    }

    // Detect DVD/Blu-ray disc trees (`BDMV`, `VIDEO_TS`, `CERTIFICATE`, etc.) and pick at most
    // one job-level deobfuscation target so disc trees and multi-file obfuscated packs stay intact
    // while single-payload releases (even inside subdirectories) are cleanly renamed.
    let skip_deobfuscate =
        (extracted_any && unpack_staging.exists() && contains_disc_structure(&unpack_staging))
            || contains_disc_structure(&job.work_dir);
    let deobf_target =
        select_deobfuscation_target(&job.name, &candidate_files, skip_deobfuscate, cfg);

    // Apply Sorting, Deobfuscation & Magic-byte extension recovery
    let mut staged_files = Vec::new();
    let mut deobf_renames: Vec<String> = Vec::new();
    for (root_dir, src) in candidate_files {
        if !src.is_file() {
            return Err(NzbError::Storage(format!(
                "Staged candidate file disappeared before publish: {}",
                src.file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "unknown".into())
            )));
        }
        let fsize = std::fs::metadata(&src).map(|m| m.len()).unwrap_or(0);
        let allow_deobf = deobf_target.as_deref() == Some(src.as_path());
        let plan = plan_file_sort_in_root(
            &job.name,
            &job.category,
            Some(&root_dir),
            &src,
            fsize,
            skip_deobfuscate,
            Some(allow_deobf),
            cfg,
        );
        if plan.deobfuscated || plan.recovered_extension.is_some() || plan.matched_rule.is_some() {
            let old_name = src
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| src.display().to_string());
            let new_rel = plan.relative_output_path.to_string_lossy();
            deobf_renames.push(format!(
                "{old_name}->{new_rel}(deobf={},ext_rec={},rule={})",
                plan.deobfuscated,
                plan.recovered_extension.as_deref().unwrap_or("none"),
                plan.matched_rule.as_deref().unwrap_or("none")
            ));
        }
        let rel_out = if broken_output_files.contains(&src) {
            append_broken_suffix(&plan.relative_output_path)
        } else {
            plan.relative_output_path
        };
        let dest = unique_file_path(&publish_staging.join(&rel_out));
        if let Some(p) = dest.parent() {
            std::fs::create_dir_all(p)?;
        }
        if unpack_on_target_fs && publish_on_target_fs && src.starts_with(&unpack_staging) {
            stage_file_for_publish(&src, &dest, true)?;
        } else {
            stage_file_hardlink_or_copy(&src, &dest)?;
        }
        staged_files.push(dest);
    }
    if !deobf_renames.is_empty() {
        tracing::info!(
            component = "postproc",
            nzo_id = %job.nzo_id,
            count = deobf_renames.len(),
            renames = %format_capped_list(&deobf_renames, 15),
            "Applied deobfuscation/sorting renames"
        );
    }

    // Step 4: Cleanup & Unwanted Extensions Check on Final Files
    let cleanup = run_cleanup_and_checks(&publish_staging, cfg)?;
    let expected_after_cleanup = staged_files
        .len()
        .saturating_sub(cleanup.removed_files.len());
    if cleanup.retained_files.len() + cleanup.errors.len() < expected_after_cleanup {
        let _ = std::fs::remove_dir_all(&publish_staging);
        return Err(NzbError::Storage(format!(
            "Publish staging lost file(s) before cleanup ({} retained vs {} expected)",
            cleanup.retained_files.len(),
            expected_after_cleanup
        )));
    }
    let samples_removed = cleanup
        .removed_files
        .iter()
        .filter(|p| is_sample_like_path(p))
        .count();
    if !cleanup.removed_files.is_empty() || !cleanup.errors.is_empty() {
        tracing::info!(
            component = "postproc",
            nzo_id = %job.nzo_id,
            deleted = cleanup.removed_files.len(),
            samples_removed,
            retained = cleanup.retained_files.len(),
            errors = cleanup.errors.len(),
            "Cleanup and sample filtering completed"
        );
        if !cleanup.errors.is_empty() {
            tracing::warn!(
                component = "postproc",
                nzo_id = %job.nzo_id,
                errors = %format_capped_list(&cleanup.errors, 10),
                "Cleanup reported errors"
            );
        }
        stages.push(StageLogEntry {
            name: "Cleanup".into(),
            actions: vec![format!(
                "Removed {} file(s), retained {}, errors {}",
                cleanup.removed_files.len(),
                cleanup.retained_files.len(),
                cleanup.errors.len()
            )],
        });
    }

    if !cleanup.unwanted_matches.is_empty() {
        let names: Vec<String> = cleanup
            .unwanted_matches
            .iter()
            .filter_map(|p| p.file_name().map(|s| s.to_string_lossy().into_owned()))
            .collect();
        let action = match cfg.unwanted_extensions_mode {
            UnwantedExtAction::Pause => "pause",
            UnwantedExtAction::Fail => "fail",
            UnwantedExtAction::Off => "off",
        };
        tracing::warn!(
            component = "postproc",
            nzo_id = %job.nzo_id,
            action,
            count = names.len(),
            files = %format_capped_list(&names, 15),
            "Unwanted extensions detected in staged files"
        );
        let msg = format!(
            "Unwanted extension detected in final files: {}",
            names.join(", ")
        );
        match cfg.unwanted_extensions_mode {
            UnwantedExtAction::Pause => {
                let _ = std::fs::remove_dir_all(&publish_staging);
                if unpack_on_target_fs {
                    let _ = std::fs::remove_dir_all(&unpack_staging);
                }
                if let Ok(files) = list_non_meta_files(&job.work_dir) {
                    if !files.is_empty() {
                        persist_postproc_checkpoint(
                            store,
                            &job.nzo_id,
                            &job.work_dir,
                            "cleanup",
                            verified_ok,
                            &files,
                        )
                        .await;
                    }
                }
                return Ok(PostProcResult::Paused {
                    reason: msg,
                    stages,
                });
            }
            UnwantedExtAction::Fail => {
                let _ = std::fs::remove_dir_all(&publish_staging);
                if unpack_on_target_fs {
                    let _ = std::fs::remove_dir_all(&unpack_staging);
                }
                script_ctx.unwanted_ext = true;
                job.fail_message = msg.clone();
                let script_log = maybe_run_pp_script(
                    cfg,
                    job,
                    &job.work_dir,
                    3,
                    false,
                    &[],
                    primary_group,
                    &script_ctx,
                    faults,
                )
                .await;
                return Ok(PostProcResult::Failed {
                    reason: msg,
                    stages,
                    script_log,
                });
            }
            UnwantedExtAction::Off => {}
        }
    }

    // Step 5: Atomic / Cross-Volume Publish to Category Target Directory
    if cancel.load(Ordering::Relaxed) {
        let _ = std::fs::remove_dir_all(&publish_staging);
        return Err(NzbError::Cancelled);
    }
    if job.status != JobStatus::Moving {
        job.status = JobStatus::Moving;
        let _ = store.update_job(job);
    }
    let (target_base, omit_subdir) = resolve_job_target_dir(cfg, &job.category);
    assert_within_allowed_roots(&target_base, &cfg.effective_root_dirs())?;

    if faults.disk_full_complete.load(Ordering::SeqCst) {
        let _ = std::fs::remove_dir_all(&publish_staging);
        return Err(NzbError::DiskFull(
            "Injected fault: complete destination disk full".into(),
        ));
    }
    if faults.fail_at_publish_start.load(Ordering::SeqCst) {
        let _ = std::fs::remove_dir_all(&publish_staging);
        return Err(NzbError::Storage(
            "Injected fault: crash at publish start".into(),
        ));
    }

    std::fs::create_dir_all(&target_base)?;

    let force_cross = faults.force_cross_device_copy.load(Ordering::SeqCst);
    let fail_after_publish = faults
        .fail_after_publish_before_commit
        .load(Ordering::SeqCst);
    let has_script = {
        let s = job.script.trim();
        !s.is_empty() && !s.eq_ignore_ascii_case("none") && !s.eq_ignore_ascii_case("default")
    };
    let dest_for_publish = if omit_subdir {
        target_base.clone()
    } else {
        let desired = target_base.join(nzbrush_core::nzb::sanitize_dir_name(&job.name));
        unique_dir_path(&desired)
    };

    // Execute publish AND atomic `published = true` persistence synchronously inside the SAME
    // `spawn_blocking` closure so:
    //  1. A shutdown during a slow cross-device copy cancels within ~4 MiB, cleans up the
    //     staging temp dir, leaves `work_dir` intact, and exits well within the shutdown window.
    //  2. Once the atomic rename into `complete_dir` succeeds, there is ZERO `.await` point
    //     before `store.update_job` persists `published = true` and `final_dir`, so even an
    //     aborted outer future can never leave an uncommitted published directory that would
    //     duplicate into `<name>.1` on restart.
    let partial_reason: Option<String> = if partial_broken_reasons.is_empty() {
        None
    } else {
        Some(sanitize_error_paths_for_config(
            &format!(
                "Partial/broken output retained (keep_broken_archives): {}",
                partial_broken_reasons.join("; ")
            ),
            cfg,
        ))
    };

    let staging_c = publish_staging.clone();
    let dest_c = dest_for_publish.clone();
    let unpack_c = unpack_staging.clone();
    let work_dir_c = job.work_dir.clone();
    let cancel_pub = Arc::clone(&cancel);
    let store_pub = Arc::clone(store);
    let mut job_snap = job.clone();
    if let Some(ref reason) = partial_reason {
        job_snap.fail_message = reason.clone();
        job_snap.warnings.push(reason.clone());
    }
    let pre_publish_stages = std::mem::take(&mut stages);
    let expected_publish_count = cleanup.retained_files.len();
    let publish_start = Instant::now();
    let span = tracing::Span::current();

    let publish_res = tokio::task::spawn_blocking(move || {
        let _enter = span.enter();
        let mut remote_staging_guard = remote_staging_guard;
        let published_files_opt: Result<Option<Vec<PathBuf>>> = if omit_subdir {
            let r = move_dir_contents(
                &staging_c,
                &dest_c,
                &job_snap.nzo_id,
                force_cross,
                &cancel_pub,
            );
            if r.is_ok() {
                let _ = std::fs::remove_dir_all(&staging_c);
                remote_staging_guard.disarm(&staging_c);
            }
            r.map(Some)
        } else {
            let r = publish_directory(&staging_c, &dest_c, force_cross, &cancel_pub);
            if r.is_ok() {
                remote_staging_guard.disarm(&staging_c);
            }
            r.map(|()| None)
        };

        let published_files_opt = match published_files_opt {
            Ok(v) => v,
            Err(err) => {
                if matches!(err, NzbError::Cancelled) {
                    let _ = std::fs::remove_dir_all(&staging_c);
                }
                return Err(err);
            }
        };

        if fail_after_publish {
            // Preserve fault-injection point between publish and DB commit.
            return Ok((dest_c, Vec::new(), job_snap, true));
        }

        let final_files = match published_files_opt {
            Some(files) => files,
            None => collect_files_recursive(&dest_c)?,
        };
        if final_files.len() < expected_publish_count {
            if omit_subdir {
                for f in &final_files {
                    let _ = std::fs::remove_file(f);
                }
            } else {
                let _ = std::fs::remove_dir_all(&dest_c);
            }
            return Err(NzbError::Storage(format!(
                "Published file count ({}) fell short of staged files ({}); aborting before source cleanup",
                final_files.len(),
                expected_publish_count
            )));
        }
        let mut all_stages = pre_publish_stages;
        all_stages.push(StageLogEntry {
            name: "Move".into(),
            actions: vec![format!(
                "Published {} file(s) to {}",
                final_files.len(),
                dest_c.display()
            )],
        });

        job_snap.final_dir = Some(dest_c.clone());
        job_snap.published = true;
        job_snap.stage_log.extend(all_stages);
        if has_script {
            job_snap.status = JobStatus::RunningScript;
        }
        store_pub.update_job(&job_snap)?;

        // Clean up temporary staging & work directory only AFTER `published = true` is durable.
        let _ = std::fs::remove_dir_all(&unpack_c);
        remote_staging_guard.disarm(&unpack_c);
        let _ = std::fs::remove_dir_all(&work_dir_c);

        Ok::<_, NzbError>((dest_c, final_files, job_snap, false))
    })
    .await
    .map_err(|je| NzbError::Storage(format!("Publish worker panicked: {je}")))??;

    let (final_dir, final_files, updated_job, injected_commit_fault) = publish_res;
    if injected_commit_fault {
        // Record final_dir on job so caller can test crash between publish and DB commit
        job.final_dir = Some(final_dir);
        job.published = true;
        return Err(NzbError::Storage(
            "Injected fault: crash after publish before DB commit".into(),
        ));
    }
    *job = updated_job;
    tracing::info!(
        component = "postproc",
        nzo_id = %job.nzo_id,
        storage = %final_dir.display(),
        category = %job.category,
        category_dir = %target_base.display(),
        flat_unpack = cfg.flat_unpack,
        single_file = final_files.len() == 1,
        files = final_files.len(),
        omit_subdir,
        partial = partial_reason.is_some(),
        publish_staging_mode = if publish_on_target_fs {
            "target_fs"
        } else {
            "local"
        },
        elapsed_ms = publish_start.elapsed().as_millis() as u64,
        "Published job output"
    );

    // Step 6: Post-Processing Script via `NZBRUSH_*` env vars
    let is_partial = partial_reason.is_some();
    let script_pp_status = if is_partial {
        partial_broken_pp_status.max(1)
    } else {
        0
    };
    let script_log = maybe_run_pp_script(
        cfg,
        job,
        &final_dir,
        script_pp_status,
        !is_partial,
        &final_files,
        primary_group,
        &script_ctx,
        faults,
    )
    .await;

    if let Some(ref sl) = script_log {
        stages.push(StageLogEntry {
            name: "Script".into(),
            actions: vec![format!(
                "Script '{}' exited with code {}",
                sl.script_name, sl.exit_code
            )],
        });
        if !is_partial && cfg.script_can_fail && sl.exit_code != 0 {
            return Ok(PostProcResult::Failed {
                reason: format!(
                    "Post-processing script '{}' failed with exit code {}",
                    sl.script_name, sl.exit_code
                ),
                stages,
                script_log,
            });
        }
    }

    if let Some(reason) = partial_reason {
        return Ok(PostProcResult::CompletedPartial {
            final_dir,
            final_files,
            par2_verify: par2_verify_reports,
            par2_repair: par2_repair_reports,
            used_direct_unpack,
            reason,
            stages,
            script_log,
        });
    }

    Ok(PostProcResult::Completed {
        final_dir,
        final_files,
        par2_verify: par2_verify_reports,
        par2_repair: par2_repair_reports,
        used_direct_unpack,
        stages,
        script_log,
    })
}

#[allow(clippy::too_many_arguments)]
async fn maybe_run_pp_script(
    cfg: &Config,
    job: &JobRecord,
    dir: &Path,
    pp_status: i32,
    job_ok: bool,
    final_files: &[PathBuf],
    primary_group: &str,
    ctx: &PostProcScriptContext,
    faults: &FaultInjector,
) -> Option<ScriptLogRecord> {
    let sname = job.script.trim();
    if sname.is_empty()
        || sname.eq_ignore_ascii_case("none")
        || sname.eq_ignore_ascii_case("default")
    {
        return None;
    }
    faults.script_invocations.fetch_add(1, Ordering::SeqCst);
    let mut secrets: Vec<&str> = vec![&cfg.api_key, &cfg.nzb_key];
    if let Some(ref pw) = job.password {
        secrets.push(pw.as_str());
    }
    if let Some(ref cpw) = ctx.correct_password {
        secrets.push(cpw.as_str());
    }
    let script_start = Instant::now();
    match run_post_proc_script(
        cfg,
        sname,
        job,
        dir,
        pp_status,
        job_ok,
        final_files,
        primary_group,
        ctx,
        &secrets,
    )
    .await
    {
        Ok(res) => {
            let elapsed_ms = script_start.elapsed().as_millis() as u64;
            if res.log_record.exit_code == 0 {
                tracing::info!(
                    component = "postproc",
                    nzo_id = %job.nzo_id,
                    script = %sname,
                    exit_code = res.log_record.exit_code,
                    elapsed_ms,
                    script_can_fail = cfg.script_can_fail,
                    "Post-processing script completed"
                );
            } else {
                let first_line = first_non_empty_line_capped(&res.log_record.output, 200);
                tracing::warn!(
                    component = "postproc",
                    nzo_id = %job.nzo_id,
                    script = %sname,
                    exit_code = res.log_record.exit_code,
                    elapsed_ms,
                    script_can_fail = cfg.script_can_fail,
                    first_error_line = %first_line,
                    "Post-processing script exited with non-zero status"
                );
            }
            Some(res.log_record)
        }
        Err(e) => {
            let elapsed_ms = script_start.elapsed().as_millis() as u64;
            let err_str = format!("Failed to run script: {e}");
            let first_line = first_non_empty_line_capped(&err_str, 200);
            tracing::warn!(
                component = "postproc",
                nzo_id = %job.nzo_id,
                script = %sname,
                exit_code = -1i32,
                elapsed_ms,
                script_can_fail = cfg.script_can_fail,
                first_error_line = %first_line,
                "Post-processing script execution failed"
            );
            Some(ScriptLogRecord {
                id: 0,
                nzo_id: job.nzo_id.clone(),
                script_name: sname.to_string(),
                stage: "postproc".into(),
                exit_code: -1,
                output: err_str,
                started_at: jiff::Timestamp::now().as_second(),
                finished_at: jiff::Timestamp::now().as_second(),
            })
        }
    }
}
