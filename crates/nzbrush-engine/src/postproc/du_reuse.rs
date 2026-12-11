use super::archive_ops::{
    find_archive_entrypoints_for_job, needs_pre_unpack_rar_recovery_excluding, NestedPar2Mutations,
};
use super::fs_ops::{
    insert_normalized_path, list_non_meta_files, nearest_existing_ancestor, normalize_lexical_path,
    path_matches_path_set, paths_on_different_filesystems, paths_overlap, paths_refer_to_same_file,
    resolve_job_target_dir, sanitize_error_paths_for_config,
};
use crate::fault::FaultInjector;
use nzbrush_core::archive::{
    detect_archive_format, parse_7z_volume_name, parse_7z_volume_path, parse_rar_volume_name,
    parse_zip_volume_path, strip_dedup_numeric_suffix, ExtractReport, PasswordCandidate,
};
use nzbrush_core::config::Config;
use nzbrush_core::error::Result;
use nzbrush_core::par2::Par2RepairReport;
use nzbrush_core::sorting::assert_within_allowed_roots;
use nzbrush_core::state::JobRecord;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

#[cfg(any(target_os = "macos", test))]
pub(super) fn swap_first_ascii_case(s: &str) -> Option<String> {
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

pub(super) fn apply_nested_par2_mutations(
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

/// Probe and prepare a hidden unpack staging directory directly on `target_base` when the job's
/// publish destination resides on a different filesystem from `job.work_dir` (or when cross-FS
/// staging is simulated via `FaultInjector::simulate_different_target_fs`).
///
/// Returns `Some(remote_unpack_dir)` only when all security, non-overlap, cross-FS, and
/// writability checks succeed; returns `None` to fall back cleanly to local `work_dir/_UNPACK_`.
pub(super) fn try_prepare_target_fs_unpack_staging(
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

/// Compare two paths logically relative to `work_dir` even when one or both paths no longer
/// exist on disk (e.g. a pre-rename obfuscated source volume after atomic `fs::rename`).
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn logical_path_eq(work_dir: &Path, a: &Path, b: &Path) -> bool {
    let norm = WorkDirPathNormalizer::new(work_dir);
    norm.key(a) == norm.key(b)
}

/// Returns `true` if `path` looks like an archive or split archive volume by magic bytes OR
/// filename extension (including `.rar`, `.partN.rar`, `.r00`..`.z99`, `.zip`, `.zip.NNN`, `.7z`,
/// `.7z.NNN`, `.tar`, `.gz`, `.tgz`, `.bz2`, `.tbz2`, `.xz`, `.txz`, and `.001`..`.999`).
pub(super) fn is_archive_or_volume_path(path: &Path) -> bool {
    if detect_archive_format(path).is_some()
        || parse_7z_volume_path(path).is_some()
        || parse_zip_volume_path(path).is_some()
    {
        return true;
    }
    let Some(leaf) = path.file_name().map(|s| s.to_string_lossy()) else {
        return false;
    };
    let lower = leaf.to_ascii_lowercase();
    let check_name = |name: &str| -> bool {
        if parse_rar_volume_name(name).is_some()
            || parse_7z_volume_name(name).is_some()
            || parse_zip_volume_path(Path::new(name)).is_some()
        {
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
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn evaluate_direct_unpack_reuse(
    work_dir: &Path,
    unpack_staging: &Path,
    du_rep: &ExtractReport,
    par2_repair_reports: &[Par2RepairReport],
    had_rar_repair: bool,
    partial_broken_pp_status: i32,
    passwords: &[PasswordCandidate],
) -> Result<DirectUnpackReuseDecision> {
    evaluate_direct_unpack_reuse_for_job(
        work_dir,
        unpack_staging,
        du_rep,
        par2_repair_reports,
        had_rar_repair,
        partial_broken_pp_status,
        passwords,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn evaluate_direct_unpack_reuse_for_job(
    work_dir: &Path,
    unpack_staging: &Path,
    du_rep: &ExtractReport,
    par2_repair_reports: &[Par2RepairReport],
    had_rar_repair: bool,
    partial_broken_pp_status: i32,
    passwords: &[PasswordCandidate],
    job_name: Option<&str>,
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

    let post_rename_work_files = list_non_meta_files(work_dir)?;
    let post_rename_entrypoints =
        find_archive_entrypoints_for_job(&post_rename_work_files, passwords, job_name);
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
        if !path_matches_path_set(&remapped_set, ren.dst) && is_archive_or_volume_path(ren.dst) {
            return Ok(DirectUnpackReuseDecision::Fallback {
                reason: "renamed_archive_not_in_direct_unpack",
            });
        }
    }

    if needs_pre_unpack_rar_recovery_excluding(
        &post_rename_work_files,
        &post_rename_entrypoints,
        &remapped_set,
    ) {
        return Ok(DirectUnpackReuseDecision::Fallback {
            reason: "pre_unpack_rar_recovery_needed",
        });
    }

    Ok(DirectUnpackReuseDecision::Reuse {
        remapped_sources,
        renamed_volumes,
    })
}
