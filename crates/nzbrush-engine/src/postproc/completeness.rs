use super::archive_ops::{parse_split_7z_volume_with_dedup, parse_split_zip_volume_with_dedup};
use super::fs_ops::{
    collect_intact_prefix_paths_for_files, dedup_base_key, find_par2_files_with_intact,
    insert_normalized_path, path_matches_path_set, path_rel_forward_slash, paths_refer_to_same_dir,
    paths_refer_to_same_file,
};
use super::par2_helpers::{
    append_repair_stage_actions, format_capped_list, ObfuscatedPar2SetAllowance,
};
use nzbrush_core::archive::{parse_rar_volume_name, strip_dedup_numeric_suffix, RarVolumeScheme};
use nzbrush_core::config::{Config, PostProcessLevel};
use nzbrush_core::error::{NzbError, Result};
use nzbrush_core::par2::{is_quick_check_ignored_file, Par2RepairReport, Par2VerifyReport};
use nzbrush_core::rar_recovery::is_rar_rev_file;
use nzbrush_core::sorting::is_obfuscated_filename;
use nzbrush_core::state::{
    strip_dedup_filename_suffix, JobFileRecord, JobRecord, JobSegmentRecord, SegmentState,
    StageLogEntry, StateStore,
};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum MultiVolumeSetKey {
    Rar {
        scheme: RarVolumeScheme,
        stem_lower: String,
    },
    SevenZ {
        base_lower: String,
    },
    SplitZip {
        base_lower: String,
    },
}

fn parse_multivolume_archive_member(path: &Path) -> Option<(MultiVolumeSetKey, usize, bool)> {
    if let Some((base, vol, dedup)) = parse_split_7z_volume_with_dedup(path) {
        return Some((
            MultiVolumeSetKey::SevenZ {
                base_lower: base.to_ascii_lowercase(),
            },
            vol as usize,
            dedup.is_some(),
        ));
    }
    if let Some((base, vol, dedup)) = parse_split_zip_volume_with_dedup(path) {
        return Some((
            MultiVolumeSetKey::SplitZip {
                base_lower: base.to_ascii_lowercase(),
            },
            vol as usize,
            dedup.is_some(),
        ));
    }
    let leaf = path.file_name()?.to_str()?;
    let leaf_lower = leaf.to_ascii_lowercase();
    let (base_lower, is_dedup) = match strip_dedup_numeric_suffix(&leaf_lower) {
        Some((base, _)) => (base, true),
        None => (leaf_lower, false),
    };
    let parsed = parse_rar_volume_name(&base_lower)?;
    Some((
        MultiVolumeSetKey::Rar {
            scheme: parsed.scheme,
            stem_lower: parsed.stem.to_ascii_lowercase(),
        },
        parsed.order,
        is_dedup,
    ))
}

/// Returns `true` when an absent (`!work_dir.join(filename).exists()`) incomplete NZB file entry
/// is a numeric-dedup sibling of a volume already extracted as part of a multi-volume archive set
/// (RAR, split `.7z.NNN`, or byte-split `.zip.NNN`) in the same directory.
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
    let Some((f_set_key, f_order, _)) = parse_multivolume_archive_member(Path::new(&f_leaf_lower))
    else {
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
        if let Some((src_set_key, src_order, _)) =
            parse_multivolume_archive_member(Path::new(&src_leaf_lower))
        {
            if src_set_key == f_set_key {
                extracted_set_orders.insert(src_order);
                if src_order == f_order && src_leaf_lower != f_leaf_lower {
                    has_extracted_sibling = true;
                }
            }
        }
    }

    if !has_extracted_sibling || extracted_set_orders.len() < 2 {
        return false;
    }

    // Reject if any unextracted volume of the same multi-volume set remains on disk outside
    // `archive_source_files` (protecting incomplete distinct 2nd archive sets).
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
        if let Some((entry_set_key, _, _)) =
            parse_multivolume_archive_member(Path::new(&entry_leaf_lower))
        {
            if entry_set_key == f_set_key {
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

pub(super) fn count_incomplete_segments(segs: &[JobSegmentRecord]) -> usize {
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

fn is_distinct_named_media_ext(ext: &str) -> bool {
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "jpg"
            | "jpeg"
            | "png"
            | "gif"
            | "webp"
            | "bmp"
            | "mkv"
            | "mp4"
            | "avi"
            | "mov"
            | "wmv"
            | "flv"
            | "mp3"
            | "flac"
            | "wav"
            | "ogg"
            | "m4a"
            | "srt"
            | "sub"
            | "idx"
            | "ass"
            | "ssa"
            | "vtt"
            | "pdf"
            | "epub"
            | "cbz"
            | "cbr"
            | "cb7"
            | "cbt"
            | "txt"
    )
}

fn is_reconstructed_fallback_name_compatible(filename: &str, recon_name: &str) -> bool {
    let f_path = Path::new(filename);
    let Some(f_ext) = f_path.extension().and_then(|e| e.to_str()) else {
        return true;
    };
    if f_ext.bytes().all(|b| b.is_ascii_digit())
        || matches!(
            f_ext.to_ascii_lowercase().as_str(),
            "bin" | "dat" | "tmp" | "raw" | "obf" | "unk"
        )
    {
        return true;
    }
    if let Some(r_ext) = Path::new(recon_name).extension().and_then(|e| e.to_str()) {
        if f_ext.eq_ignore_ascii_case(r_ext) {
            return true;
        }
    }
    let f_leaf = f_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(filename);
    let r_leaf = Path::new(recon_name)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(recon_name);
    if parse_rar_volume_name(&f_leaf.to_ascii_lowercase()).is_some()
        && parse_rar_volume_name(&r_leaf.to_ascii_lowercase()).is_some()
    {
        return true;
    }
    let primary_stem = f_leaf.split('.').next().unwrap_or("");
    if is_obfuscated_filename(primary_stem) {
        return true;
    }
    !is_distinct_named_media_ext(f_ext)
}

fn is_obfuscated_par2_ext_allowed(filename: &str) -> bool {
    let Some(ext) = Path::new(filename).extension().and_then(|e| e.to_str()) else {
        return true;
    };
    ext.bytes().all(|b| b.is_ascii_digit())
        || matches!(
            ext.to_ascii_lowercase().as_str(),
            "bin" | "dat" | "tmp" | "raw" | "obf" | "par"
        )
}

fn matches_absent_obfuscated_par2_recovery_volume(
    filename: &str,
    declared_bytes: u64,
    allowances: &[ObfuscatedPar2SetAllowance],
) -> bool {
    if allowances.is_empty() || !is_obfuscated_par2_ext_allowed(filename) {
        return false;
    }
    // Never classify a RAR volume (`foo.part02.rar` / `foo.r00`) or split `.7z`/`.zip` volume as PAR2.
    let path = Path::new(filename);
    if parse_multivolume_archive_member(path).is_some() {
        return false;
    }
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(filename);
    let stem_lower = stem.to_ascii_lowercase();
    let stem_is_obf = is_obfuscated_filename(stem);
    allowances.iter().any(|alw| {
        declared_bytes <= alw.max_recovery_vol_bytes
            && (stem_is_obf || alw.source_stems_lower.contains(&stem_lower))
    })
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
    if let Some(idx) = specs.iter().position(|(recon_name, recon_len)| {
        is_reconstructed_fallback_name_compatible(filename, recon_name)
            && reconstructed_size_compatible(declared_bytes, seg_count, *recon_len)
    }) {
        specs.remove(idx);
        return true;
    }
    false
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

/// Completeness Gate (runs at ALL `pp_level`s, including `PostProcessLevel::Download`):
/// refuse to publish any downloaded non-PAR2 file that suffered missing/failed articles or
/// incomplete assembly unless it was verified/repaired by PAR2, unpacked cleanly (e.g. RAR
/// RR/.rev), explicitly ignored via `quick_check_ext_ignore`, recovered via a content-verified
/// intact duplicate sibling (at `pp_level >= Repair`), or already accounted for under
/// `keep_broken_archives`.
///
/// Returns `Ok(None)` when all files pass the gate, or `Ok(Some(reason))` when uncovered
/// incomplete files force failure (after cleaning `unpack_staging` and recording the Verify stage).
#[allow(clippy::too_many_arguments)]
pub(super) async fn run_completeness_gate(
    cfg: &Config,
    store: &Arc<StateStore>,
    job: &JobRecord,
    unpack_staging: &Path,
    extracted_any: bool,
    verified_ok: bool,
    par2_verify_reports: &[Par2VerifyReport],
    par2_repair_reports: &[Par2RepairReport],
    par2_reconstructed_from_scratch_specs: &[(String, u64)],
    par2_ignored_missing_specs: &[(String, u64)],
    missing_obf_index_max_bytes: &[u64],
    obfuscated_par2_allowances: &[ObfuscatedPar2SetAllowance],
    sfv_verified_siblings: &HashMap<String, PathBuf>,
    rar_repaired_paths: &HashSet<PathBuf>,
    broken_output_files: &HashSet<PathBuf>,
    par2_broken_covered_paths: &HashSet<PathBuf>,
    archive_source_files: &mut HashSet<PathBuf>,
    claimed_protected_paths: &mut HashSet<PathBuf>,
    par2_covered_paths: &mut HashSet<PathBuf>,
    par2_detected_paths: &mut HashSet<PathBuf>,
    stages: &mut Vec<StageLogEntry>,
) -> Result<Option<String>> {
    let allow_dup_cleanup = job.pp_level.as_i32() >= PostProcessLevel::Repair.as_i32();
    let job_files = store.get_job_files(&job.nzo_id)?;
    let mut incomplete_candidates = Vec::new();
    let mut vanished_completed_candidates = Vec::new();
    for f in &job_files {
        if f.deleted || f.is_par2 || f.is_par2_recovery {
            continue;
        }
        if is_rar_rev_file(Path::new(&f.filename)) {
            continue;
        }
        let segs = store.get_file_segments(&job.nzo_id, f.file_index)?;
        let incomplete_segs = count_incomplete_segments(&segs);
        let incomplete_assembly = incomplete_segs == 0 && file_has_incomplete_assembly(f, &segs);
        if incomplete_segs == 0 && !incomplete_assembly {
            if !extracted_any && f.completed && !job.work_dir.join(&f.filename).exists() {
                vanished_completed_candidates.push((f, segs.len()));
            }
            continue;
        }
        incomplete_candidates.push((f, segs, incomplete_segs, incomplete_assembly));
    }
    if incomplete_candidates.is_empty() && vanished_completed_candidates.is_empty() {
        return Ok(None);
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
            insert_normalized_path(par2_detected_paths, p);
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
            !(path_matches_path_set(par2_detected_paths, &p)
                && !path_matches_path_set(claimed_protected_paths, &p))
        })
        .count();
    let active_covered_job_file_names: HashSet<String> = job_files
        .iter()
        .filter(|f| {
            !f.deleted && path_matches_path_set(par2_covered_paths, &job.work_dir.join(&f.filename))
        })
        .map(|f| f.filename.replace('\\', "/").to_lowercase())
        .collect();
    let all_active_job_file_names: HashSet<String> = job_files
        .iter()
        .filter(|f| !f.deleted)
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
    let mut remaining_ignored_missing_specs: Vec<(String, u64)> = par2_ignored_missing_specs
        .iter()
        .filter(|(name, _)| {
            !all_active_job_file_names.contains(&name.replace('\\', "/").to_lowercase())
        })
        .cloned()
        .collect();
    let mut par2_consumed_paths: HashSet<PathBuf> = HashSet::new();
    for rrep in par2_repair_reports {
        for (src, dst) in &rrep.zero_copy_renames {
            insert_normalized_path(&mut par2_consumed_paths, src.clone());
            insert_normalized_path(&mut par2_consumed_paths, dst.clone());
        }
        for extra in &rrep.removed_extra_sources {
            insert_normalized_path(&mut par2_consumed_paths, extra.clone());
        }
    }
    let mut remaining_obf_index_caps = missing_obf_index_max_bytes.to_vec();
    remaining_obf_index_caps.sort_unstable();

    let mut intact_siblings_by_base: Option<HashMap<String, Vec<IntactSiblingCandidate>>> = None;
    let mut reserved_replacement_sources: HashSet<PathBuf> = HashSet::new();
    let mut verified_damaged_duplicates: Vec<VerifiedDamagedDuplicate> = Vec::new();
    let mut verified_primary_replacements: Vec<VerifiedPrimaryReplacement> = Vec::new();
    let mut uncovered_incomplete_files: Vec<String> = Vec::new();
    for (f, segs, incomplete_segs, incomplete_assembly) in incomplete_candidates {
        let fpath = job.work_dir.join(&f.filename);
        let in_archive_sources = path_matches_path_set(archive_source_files, &fpath);
        if path_matches_path_set(par2_covered_paths, &fpath)
            || path_matches_path_set(rar_repaired_paths, &fpath)
            || (in_archive_sources && job.pp_level != PostProcessLevel::Unpack)
            || path_matches_path_set(broken_output_files, &fpath)
            || path_matches_path_set(par2_broken_covered_paths, &fpath)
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
            if path_matches_path_set(par2_detected_paths, &fpath)
                && !path_matches_path_set(claimed_protected_paths, &fpath)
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
                        par2_covered_paths,
                        rar_repaired_paths,
                        broken_output_files,
                        par2_broken_covered_paths,
                        par2_detected_paths,
                        claimed_protected_paths,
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

                let candidates = lookup_intact_siblings(siblings_map, &f_base_key, &f_exact_lower);

                let mut matched_recovery = false;
                for cand in candidates {
                    if paths_refer_to_same_file(&fpath, &cand.path) {
                        continue;
                    }
                    let cand_is_suffixed_child_of_f = strip_dedup_filename_suffix(&cand.filename)
                        .is_some_and(|b| b.replace('\\', "/").to_lowercase() == f_exact_lower);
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
                        par2_covered_paths,
                        rar_repaired_paths,
                        broken_output_files,
                        par2_broken_covered_paths,
                        par2_detected_paths,
                        claimed_protected_paths,
                    )?);
                }
                let siblings_map = intact_siblings_by_base
                    .as_ref()
                    .expect("intact_siblings_by_base initialized above");
                let candidates = lookup_intact_siblings(siblings_map, &f_base_key, &f_exact_lower);
                let mut matched_sfv_sibling = false;
                for cand in candidates {
                    if !paths_refer_to_same_file(&cand.path, sfv_sib_path)
                        || path_matches_path_set(&reserved_replacement_sources, &cand.path)
                    {
                        continue;
                    }
                    let cand_is_suffixed_child_of_f = strip_dedup_filename_suffix(&cand.filename)
                        .is_some_and(|b| b.replace('\\', "/").to_lowercase() == f_exact_lower);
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
                archive_source_files,
            ) {
                if job.pp_level == PostProcessLevel::Unpack && f_stripped.is_none() {
                    if intact_siblings_by_base.is_none() {
                        intact_siblings_by_base = Some(collect_intact_sibling_candidates(
                            store,
                            &job.nzo_id,
                            &job.work_dir,
                            &job_files,
                            par2_covered_paths,
                            rar_repaired_paths,
                            broken_output_files,
                            par2_broken_covered_paths,
                            par2_detected_paths,
                            claimed_protected_paths,
                        )?);
                    }
                    let siblings_map = intact_siblings_by_base
                        .as_ref()
                        .expect("intact_siblings_by_base initialized above");
                    let candidates =
                        lookup_intact_siblings(siblings_map, &f_base_key, &f_exact_lower);
                    let mut scheduled_rename = false;
                    for cand in candidates {
                        if !path_matches_path_set(archive_source_files, &cand.path)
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
                // recovery blocks (requires compatible name/extension AND realistic yEnc wire size).
                if consume_matching_reconstructed_spec(
                    &mut remaining_reconstructed_specs,
                    &f.filename,
                    f.declared_bytes,
                    segs.len(),
                ) {
                    continue;
                }
                // Absent obfuscated companion (e.g. `.nfo`/`.sfv`/`.srr`) intentionally skipped by
                // PAR2 `quick_check_ext_ignore`.
                if non_par2_data_count > 0
                    && consume_matching_reconstructed_spec(
                        &mut remaining_ignored_missing_specs,
                        &f.filename,
                        f.declared_bytes,
                        segs.len(),
                    )
                {
                    continue;
                }
                // Absent obfuscated PAR2 index file for an obfuscated PAR2 set that had no on-disk
                // index-only PAR2 file (bounded per-set by estimated index size).
                if is_obfuscated_par2_ext_allowed(&f.filename) {
                    if let Some(idx) = remaining_obf_index_caps
                        .iter()
                        .position(|&cap| f.declared_bytes <= cap)
                    {
                        remaining_obf_index_caps.remove(idx);
                        continue;
                    }
                }
                // Unneeded absent obfuscated PAR2 recovery volume belonging to an already-verified
                // obfuscated PAR2 set when real non-PAR2 data files are verified/present.
                if non_par2_data_count > 0
                    && matches_absent_obfuscated_par2_recovery_volume(
                        &f.filename,
                        f.declared_bytes,
                        obfuscated_par2_allowances,
                    )
                {
                    continue;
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

    if !extracted_any {
        for (f, seg_count) in vanished_completed_candidates {
            let fpath = job.work_dir.join(&f.filename);
            if fpath.exists()
                || path_matches_path_set(archive_source_files, &fpath)
                || path_matches_path_set(par2_covered_paths, &fpath)
                || path_matches_path_set(claimed_protected_paths, &fpath)
                || path_matches_path_set(rar_repaired_paths, &fpath)
                || path_matches_path_set(broken_output_files, &fpath)
                || path_matches_path_set(par2_broken_covered_paths, &fpath)
                || path_matches_path_set(par2_detected_paths, &fpath)
                || path_matches_path_set(&par2_consumed_paths, &fpath)
            {
                continue;
            }
            if is_quick_check_ignored_file(&f.filename, &cfg.quick_check_ext_ignore)
                && non_par2_data_count > 0
            {
                continue;
            }
            if allow_dup_cleanup {
                if intact_siblings_by_base.is_none() {
                    intact_siblings_by_base = Some(collect_intact_sibling_candidates(
                        store,
                        &job.nzo_id,
                        &job.work_dir,
                        &job_files,
                        par2_covered_paths,
                        rar_repaired_paths,
                        broken_output_files,
                        par2_broken_covered_paths,
                        par2_detected_paths,
                        claimed_protected_paths,
                    )?);
                }
                let siblings_map = intact_siblings_by_base
                    .as_ref()
                    .expect("intact_siblings_by_base initialized above");
                let f_stripped = strip_dedup_filename_suffix(&f.filename);
                let f_exact_lower = f.filename.replace('\\', "/").to_lowercase();
                let f_base_key = dedup_base_key(&f.filename);
                let candidates = lookup_intact_siblings(siblings_map, &f_base_key, &f_exact_lower);
                if f_stripped.is_some() && !candidates.is_empty() {
                    continue;
                }
            }
            if verified_ok
                && !par2_verify_reports.is_empty()
                && (consume_matching_reconstructed_spec(
                    &mut remaining_reconstructed_specs,
                    &f.filename,
                    f.declared_bytes,
                    seg_count,
                ) || (non_par2_data_count > 0
                    && consume_matching_reconstructed_spec(
                        &mut remaining_ignored_missing_specs,
                        &f.filename,
                        f.declared_bytes,
                        seg_count,
                    )))
            {
                continue;
            }
            uncovered_incomplete_files
                .push(format!("{} (missing from work directory)", f.filename));
        }
    }

    if allow_dup_cleanup
        && uncovered_incomplete_files.is_empty()
        && (!verified_damaged_duplicates.is_empty() || !verified_primary_replacements.is_empty())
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
                let ref_was_archive = path_matches_path_set(archive_source_files, &rep.ref_path);
                let ref_was_claimed = path_matches_path_set(claimed_protected_paths, &rep.ref_path);
                let ref_was_par2 = path_matches_path_set(par2_covered_paths, &rep.ref_path);
                match std::fs::rename(&rep.ref_path, &rep.damaged_path) {
                    Ok(()) => {
                        let _ = store.mark_job_file_deleted(&job.nzo_id, rep.damaged_file_index);
                        if rep.ref_file_index.is_some() {
                            let _ = store.rename_job_file(
                                &job.nzo_id,
                                &rep.ref_name,
                                &rep.damaged_name,
                            );
                        }
                        if ref_was_archive {
                            insert_normalized_path(archive_source_files, rep.damaged_path.clone());
                        }
                        if ref_was_claimed {
                            insert_normalized_path(
                                claimed_protected_paths,
                                rep.damaged_path.clone(),
                            );
                        }
                        if ref_was_par2 {
                            insert_normalized_path(par2_covered_paths, rep.damaged_path.clone());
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
            append_repair_stage_actions(stages, gate_cleanup_actions);
        }
    }

    if !uncovered_incomplete_files.is_empty() {
        let _ = std::fs::remove_dir_all(unpack_staging);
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
        return Ok(Some(reason));
    }
    Ok(None)
}
