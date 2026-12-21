use super::archive_ops::{
    find_archive_entrypoints_for_job, has_explicit_archive_or_volume_ext,
    needs_pre_unpack_rar_recovery_excluding, NestedPar2Mutations,
};
use super::fs_ops::{
    insert_normalized_path, list_non_meta_files, nearest_existing_ancestor, normalize_lexical_path,
    path_matches_path_set, paths_on_different_filesystems, paths_overlap, paths_refer_to_same_file,
    resolve_job_target_dir, sanitize_error_paths_for_config,
};
use crate::fault::FaultInjector;
use nzbrush_core::archive::{
    detect_archive_format, discover_rar_volumes_with_passwords, effective_rar_set_key,
    ArchiveFormat, DirectUnpackCompletedSet, DirectUnpackMultiSetMeta, ExtractReport,
    PasswordCandidate,
};
use nzbrush_core::config::Config;
use nzbrush_core::error::Result;
use nzbrush_core::par2::{NestedPar2Cache, Par2RepairReport};
use nzbrush_core::sorting::assert_within_allowed_roots;
use nzbrush_core::state::JobRecord;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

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

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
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

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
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
pub(crate) fn is_archive_or_volume_path(path: &Path) -> bool {
    detect_archive_format(path).is_some() || has_explicit_archive_or_volume_ext(path)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DirectUnpackReusableSet {
    pub entrypoint: PathBuf,
    pub slot_dir: PathBuf,
    pub format: ArchiveFormat,
    pub remapped_sources: Vec<PathBuf>,
    pub extracted_files: Vec<PathBuf>,
    pub desired_targets: HashMap<PathBuf, PathBuf>,
    pub collision_renames: usize,
    pub used_password_source: Option<String>,
    pub encrypted: bool,
    pub renamed_volumes: usize,
}

pub(super) struct PartialReuseSlotsGuard {
    slot_dirs: Vec<PathBuf>,
}

impl PartialReuseSlotsGuard {
    pub(super) fn new(sets: &[DirectUnpackReusableSet]) -> Self {
        Self {
            slot_dirs: sets.iter().map(|s| s.slot_dir.clone()).collect(),
        }
    }

    pub(super) fn cleanup_now(&self) {
        for dir in &self.slot_dirs {
            if dir.exists() {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    }
}

impl Drop for PartialReuseSlotsGuard {
    fn drop(&mut self) {
        self.cleanup_now();
    }
}

pub(super) fn invalidate_rar_repaired_reusable_sets(
    reusable_sets: &mut Vec<DirectUnpackReusableSet>,
    rar_repaired_paths: &HashSet<PathBuf>,
    nested_par2_cache: Option<&Arc<Mutex<NestedPar2Cache>>>,
) {
    if rar_repaired_paths.is_empty() {
        return;
    }
    reusable_sets.retain(|rs| {
        let touched = rs
            .remapped_sources
            .iter()
            .any(|src| path_matches_path_set(rar_repaired_paths, src));
        if touched {
            if rs.slot_dir.exists() {
                let _ = std::fs::remove_dir_all(&rs.slot_dir);
            }
            if let Some(c) = nested_par2_cache {
                let mut guard = c.lock().unwrap_or_else(|e| e.into_inner());
                for ef in &rs.extracted_files {
                    guard.invalidate_path(ef);
                }
            }
        }
        !touched
    });
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum DirectUnpackReuseDecision {
    Reuse {
        remapped_sources: Vec<PathBuf>,
        renamed_volumes: usize,
    },
    PartialReuse {
        reusable_sets: Vec<DirectUnpackReusableSet>,
        invalidated_sets: usize,
    },
    Fallback {
        reason: &'static str,
    },
}

struct NormalizedRename<'a> {
    src_key: LogicalPathKey,
    dst_key: LogicalPathKey,
    dst: &'a Path,
}

fn push_checked_zero_copy_rename<'a>(
    norm: &WorkDirPathNormalizer,
    unpack_staging: &Path,
    unpack_staging_key: &LogicalPathKey,
    src: &'a Path,
    dst: &'a Path,
    ordered_renames: &mut Vec<NormalizedRename<'a>>,
) -> std::result::Result<LogicalPathKey, &'static str> {
    let src_key = norm.key(src);
    let dst_key = norm.key(dst);
    if dst.starts_with(unpack_staging)
        || src.starts_with(unpack_staging)
        || dst_key.starts_with(unpack_staging_key)
        || src_key.starts_with(unpack_staging_key)
    {
        return Err("rename_touched_unpack_staging");
    }
    ordered_renames.push(NormalizedRename {
        src_key,
        dst_key: dst_key.clone(),
        dst,
    });
    Ok(dst_key)
}

fn apply_ordered_renames_to_source(
    orig_src: &Path,
    orig_key: &LogicalPathKey,
    ordered_renames: &[NormalizedRename<'_>],
) -> std::result::Result<(PathBuf, LogicalPathKey, bool), &'static str> {
    let mut cur_path = orig_src.to_path_buf();
    let mut cur_key = orig_key.clone();
    let mut was_renamed = false;
    for ren in ordered_renames {
        if cur_key == ren.src_key {
            if ren.src_key != ren.dst_key {
                was_renamed = true;
            }
            cur_path = ren.dst.to_path_buf();
            cur_key = ren.dst_key.clone();
        } else if cur_key == ren.dst_key && ren.src_key != ren.dst_key {
            return Err("direct_unpack_source_overwritten");
        }
    }
    Ok((cur_path, cur_key, was_renamed))
}

fn has_unmatched_renamed_archive_dest(
    ordered_renames: &[NormalizedRename<'_>],
    reusable_set: &HashSet<PathBuf>,
) -> bool {
    for (idx, ren) in ordered_renames.iter().enumerate() {
        if ordered_renames[idx + 1..]
            .iter()
            .any(|later| later.src_key == ren.dst_key)
        {
            continue;
        }
        if !path_matches_path_set(reusable_set, ren.dst) && is_archive_or_volume_path(ren.dst) {
            return true;
        }
    }
    false
}

/// Evaluate per-set Direct Unpack reuse when `DirectUnpackMultiSetMeta` was attached to `du_rep`
/// (`DirectUnpacker::finish_preserving_set_slots`), falling back to legacy single-report
/// evaluation when no per-set slot metadata is present.
#[allow(clippy::too_many_arguments)]
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn evaluate_direct_unpack_reuse_for_job_with_sets(
    work_dir: &Path,
    unpack_staging: &Path,
    du_rep: &mut ExtractReport,
    par2_repair_reports: &[Par2RepairReport],
    had_rar_repair: bool,
    rar_repaired_paths: &HashSet<PathBuf>,
    partial_broken_pp_status: i32,
    passwords: &[PasswordCandidate],
    job_name: Option<&str>,
) -> Result<DirectUnpackReuseDecision> {
    evaluate_direct_unpack_reuse_for_job_with_sets_ex(
        work_dir,
        unpack_staging,
        du_rep,
        par2_repair_reports,
        had_rar_repair,
        rar_repaired_paths,
        partial_broken_pp_status,
        passwords,
        job_name,
        false,
    )
}

/// Variant of [`evaluate_direct_unpack_reuse_for_job_with_sets`] with `dry_run_on_non_full_reuse`:
/// when `true` (fast-lane mode), any multi-set outcome other than full `Reuse` returns `Fallback`
/// WITHOUT mutating or deleting any `.du_set_*` slot directories on disk so the standard
/// post-processing worker receives an intact handoff.
#[allow(clippy::too_many_arguments)]
pub(super) fn evaluate_direct_unpack_reuse_for_job_with_sets_ex(
    work_dir: &Path,
    unpack_staging: &Path,
    du_rep: &mut ExtractReport,
    par2_repair_reports: &[Par2RepairReport],
    had_rar_repair: bool,
    rar_repaired_paths: &HashSet<PathBuf>,
    partial_broken_pp_status: i32,
    passwords: &[PasswordCandidate],
    job_name: Option<&str>,
    dry_run_on_non_full_reuse: bool,
) -> Result<DirectUnpackReuseDecision> {
    let Some(meta) = du_rep.direct_unpack_multiset.take() else {
        return evaluate_direct_unpack_reuse_for_job(
            work_dir,
            unpack_staging,
            du_rep,
            par2_repair_reports,
            had_rar_repair,
            partial_broken_pp_status,
            passwords,
            job_name,
        );
    };

    evaluate_multiset_direct_unpack_reuse(
        work_dir,
        unpack_staging,
        du_rep,
        meta,
        par2_repair_reports,
        had_rar_repair,
        rar_repaired_paths,
        partial_broken_pp_status,
        passwords,
        job_name,
        dry_run_on_non_full_reuse,
    )
}

#[derive(Default)]
struct SourceIdentities {
    #[cfg(any(unix, windows))]
    keys: HashSet<LogicalPathKey>,
    #[cfg(any(unix, windows))]
    files: HashSet<(u64, u64)>,
    #[cfg(windows)]
    incomplete: bool,
}

impl SourceIdentities {
    // Negative lookup avoids two stat calls per pair. Positive hits retain
    // the full collision check (including aliases and invalidated sets).
    fn is_duplicate<'a>(
        &mut self,
        path: &Path,
        key: &LogicalPathKey,
        original: &LogicalPathKey,
        previous: impl Iterator<Item = &'a (LogicalPathKey, LogicalPathKey, PathBuf)>,
    ) -> std::result::Result<bool, &'static str> {
        let Some(_metadata) = path.metadata().ok().filter(|m| m.is_file()) else {
            return Err("direct_unpack_source_missing");
        };
        #[cfg(unix)]
        let file_id = {
            use std::os::unix::fs::MetadataExt;
            Some((_metadata.dev(), _metadata.ino()))
        };
        #[cfg(windows)]
        let file_id = {
            // After any unsupported file ID, the index alone cannot rule out aliases.
            let id = super::fs_ops::regular_file_key(path);
            self.incomplete |= id.is_none();
            id.filter(|_| !self.incomplete)
        };
        #[cfg(any(unix, windows))]
        if let Some(id) = file_id {
            let new_key = self.keys.insert(key.clone());
            let new_file = self.files.insert(id);
            if new_key && new_file {
                return Ok(false);
            }
        }
        for (prev_orig, prev_key, prev_path) in previous {
            if key == prev_key || paths_refer_to_same_file(path, prev_path) {
                if original != prev_orig {
                    return Err("direct_unpack_source_collision");
                }
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// Keep the real first volume (including its header and package checks) and
/// every sidecar. Only omit the exact continuations consumed by one intact,
/// contiguous named set. A second RAR may affect grouping, even when obfuscated.
pub(super) fn reuse_entrypoint_inputs(
    files: &[PathBuf],
    sources: &[PathBuf],
) -> Option<Vec<PathBuf>> {
    use nzbrush_core::archive::{parse_rar_volume_name, RarVolumeScheme};
    // Each sidecar costs an extra probe here. Prefer normal discovery
    // once that cost outweighs avoiding two magic probes per continuation.
    if sources.len() < 2
        || files.len().saturating_sub(sources.len()) >= (sources.len() - 1).saturating_mul(2)
    {
        return None;
    }
    let first = &sources[0];
    let name = first.file_name()?.to_str()?;
    let key = effective_rar_set_key(name)?;
    let start = usize::from(key.0 == RarVolumeScheme::NewPart);
    let mut pending = HashSet::with_capacity(sources.len());
    for (idx, src) in sources.iter().enumerate() {
        let leaf = src.file_name()?.to_str()?;
        let parsed = parse_rar_volume_name(leaf)?;
        if src.parent() != first.parent()
            || parsed.order != idx + start
            || effective_rar_set_key(leaf).as_ref() != Some(&key)
            || !pending.insert(src)
        {
            return None;
        }
    }
    let mut inputs = Vec::new();
    for f in files {
        if pending.remove(f) {
            if f != first {
                continue;
            }
        } else if f
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(effective_rar_set_key)
            .is_some()
            || matches!(
                detect_archive_format(f),
                Some(ArchiveFormat::Rar4 | ArchiveFormat::Rar5)
            )
        {
            return None;
        }
        inputs.push(f.clone());
    }
    pending.is_empty().then_some(inputs)
}

#[allow(clippy::too_many_arguments)]
fn evaluate_multiset_direct_unpack_reuse(
    work_dir: &Path,
    unpack_staging: &Path,
    du_rep: &mut ExtractReport,
    meta: DirectUnpackMultiSetMeta,
    par2_repair_reports: &[Par2RepairReport],
    had_rar_repair: bool,
    rar_repaired_paths: &HashSet<PathBuf>,
    partial_broken_pp_status: i32,
    passwords: &[PasswordCandidate],
    job_name: Option<&str>,
    dry_run_on_non_full_reuse: bool,
) -> Result<DirectUnpackReuseDecision> {
    if partial_broken_pp_status != 0 {
        return Ok(DirectUnpackReuseDecision::Fallback {
            reason: "par2_or_partial_failure",
        });
    }
    if par2_repair_reports
        .iter()
        .any(|rrep| !rrep.verified_after_repair)
    {
        return Ok(DirectUnpackReuseDecision::Fallback {
            reason: "par2_byte_repair_occurred",
        });
    }
    if had_rar_repair && rar_repaired_paths.is_empty() {
        return Ok(DirectUnpackReuseDecision::Fallback {
            reason: "rar_repair_occurred",
        });
    }
    if !unpack_staging.is_dir()
        || meta.completed_sets.is_empty()
        || !du_rep.corrupt_files.is_empty()
    {
        return Ok(DirectUnpackReuseDecision::Fallback {
            reason: "direct_unpack_output_missing",
        });
    }

    let norm = WorkDirPathNormalizer::new(work_dir);
    let unpack_staging_key = norm.key(unpack_staging);
    let mut ordered_renames: Vec<NormalizedRename<'_>> = Vec::new();
    let mut byte_repaired_keys: HashSet<LogicalPathKey> = HashSet::new();
    let mut removed_source_keys: HashSet<LogicalPathKey> = HashSet::new();
    let mut had_any_par2_byte_repair = false;

    for rrep in par2_repair_reports {
        let mut zc_dst_keys: HashSet<LogicalPathKey> =
            HashSet::with_capacity(rrep.zero_copy_renames.len());
        for (src, dst) in &rrep.zero_copy_renames {
            match push_checked_zero_copy_rename(
                &norm,
                unpack_staging,
                &unpack_staging_key,
                src,
                dst,
                &mut ordered_renames,
            ) {
                Ok(dst_key) => {
                    zc_dst_keys.insert(dst_key);
                }
                Err(reason) => return Ok(DirectUnpackReuseDecision::Fallback { reason }),
            }
        }
        if !rrep.all_zero_copy_renames || rrep.repaired_slices > 0 {
            for fname in &rrep.repaired_files {
                let target_path = work_dir.join(fname);
                let tkey = norm.key(&target_path);
                if !zc_dst_keys.contains(&tkey) {
                    byte_repaired_keys.insert(tkey);
                    had_any_par2_byte_repair = true;
                }
            }
        }
        for extra in &rrep.removed_extra_sources {
            removed_source_keys.insert(norm.key(extra));
        }
    }

    let mut rar_repair_keys: HashSet<LogicalPathKey> = HashSet::new();
    if had_rar_repair {
        for rp in rar_repaired_paths {
            let k = norm.key(rp);
            byte_repaired_keys.insert(k.clone());
            rar_repair_keys.insert(k);
        }
    }

    struct ValidatedCandidate {
        set: DirectUnpackCompletedSet,
        remapped_sources: Vec<PathBuf>,
        remapped_set: HashSet<PathBuf>,
        renamed_volumes: usize,
    }

    let mut valid_candidates: Vec<Option<ValidatedCandidate>> = Vec::new();
    let mut global_remapped_entries: Vec<(LogicalPathKey, LogicalPathKey, PathBuf)> = Vec::new();
    let mut invalidated_sets = 0usize;
    let mut invalidated_by_par2 = false;
    let mut invalidated_by_rar = false;
    let mut last_invalid_reason: &'static str = "direct_unpack_output_missing";

    let du_cache = du_rep.nested_par2_cache.as_ref();

    let mut identities = SourceIdentities::default();
    for set in meta.completed_sets {
        if set.source_volumes.is_empty() {
            if dry_run_on_non_full_reuse {
                return Ok(DirectUnpackReuseDecision::Fallback {
                    reason: "direct_unpack_sources_empty",
                });
            }
            set.cleanup_on_disk_with_cache(unpack_staging, du_cache);
            invalidated_sets += 1;
            last_invalid_reason = "direct_unpack_sources_empty";
            continue;
        }
        if !set.slot_dir.is_dir()
            || set.extracted_files.is_empty()
            || set.extracted_files.iter().any(|ef| !ef.is_file())
        {
            if dry_run_on_non_full_reuse {
                return Ok(DirectUnpackReuseDecision::Fallback {
                    reason: "direct_unpack_output_missing",
                });
            }
            set.cleanup_on_disk_with_cache(unpack_staging, du_cache);
            invalidated_sets += 1;
            last_invalid_reason = "direct_unpack_output_missing";
            continue;
        }

        let mut set_remapped_sources: Vec<PathBuf> = Vec::with_capacity(set.source_volumes.len());
        let mut set_entries: Vec<(LogicalPathKey, LogicalPathKey, PathBuf)> =
            Vec::with_capacity(set.source_volumes.len());
        let mut set_renamed_volumes = 0usize;
        let mut set_invalid: Option<&'static str> = None;

        for orig_src in &set.source_volumes {
            let orig_key = norm.key(orig_src);
            if rar_repair_keys.contains(&orig_key) {
                invalidated_by_rar = true;
                set_invalid = Some("rar_repair_occurred");
                break;
            }
            if byte_repaired_keys.contains(&orig_key) || removed_source_keys.contains(&orig_key) {
                invalidated_by_par2 = true;
                set_invalid = Some("par2_byte_repair_occurred");
                break;
            }

            let (cur_path, cur_key, was_renamed) =
                match apply_ordered_renames_to_source(orig_src, &orig_key, &ordered_renames) {
                    Ok(res) => res,
                    Err(reason) => {
                        set_invalid = Some(reason);
                        break;
                    }
                };
            if rar_repair_keys.contains(&cur_key) {
                invalidated_by_rar = true;
                set_invalid = Some("rar_repair_occurred");
                break;
            }
            if byte_repaired_keys.contains(&cur_key) || removed_source_keys.contains(&cur_key) {
                invalidated_by_par2 = true;
                set_invalid = Some("par2_byte_repair_occurred");
                break;
            }
            match identities.is_duplicate(
                &cur_path,
                &cur_key,
                &orig_key,
                global_remapped_entries.iter().chain(set_entries.iter()),
            ) {
                Ok(true) => continue,
                Ok(false) => {}
                Err(reason) => {
                    set_invalid = Some(reason);
                    break;
                }
            }
            if was_renamed {
                set_renamed_volumes += 1;
            }
            set_entries.push((orig_key, cur_key, cur_path.clone()));
            set_remapped_sources.push(cur_path);
        }

        if let Some(reason) = set_invalid {
            if dry_run_on_non_full_reuse {
                return Ok(DirectUnpackReuseDecision::Fallback { reason });
            }
            set.cleanup_on_disk_with_cache(unpack_staging, du_cache);
            invalidated_sets += 1;
            last_invalid_reason = reason;
            continue;
        }

        let mut remapped_set: HashSet<PathBuf> =
            HashSet::with_capacity(set_remapped_sources.len() * 2);
        for src in &set_remapped_sources {
            insert_normalized_path(&mut remapped_set, src.clone());
        }
        global_remapped_entries.extend(set_entries);
        valid_candidates.push(Some(ValidatedCandidate {
            set,
            remapped_sources: set_remapped_sources,
            remapped_set,
            renamed_volumes: set_renamed_volumes,
        }));
    }

    let post_rename_work_files = list_non_meta_files(work_dir)?;
    let need_volume_completeness_probe =
        !par2_repair_reports.is_empty() || had_rar_repair || meta.had_partial_set_abort;
    let discovery_start = std::time::Instant::now();
    let reduced = match valid_candidates.as_slice() {
        [Some(c)]
            if !need_volume_completeness_probe
                && invalidated_sets == 0
                && matches!(c.set.format, ArchiveFormat::Rar4 | ArchiveFormat::Rar5) =>
        {
            reuse_entrypoint_inputs(&post_rename_work_files, &c.remapped_sources)
        }
        _ => None,
    };
    let post_rename_entrypoints = find_archive_entrypoints_for_job(
        reduced.as_deref().unwrap_or(&post_rename_work_files),
        passwords,
        job_name,
    );

    tracing::info!(
        component = "unpack",
        entrypoint_ms = discovery_start.elapsed().as_millis() as u64,
        skipped_volume_probes = reduced
            .as_ref()
            .map_or(0, |v| post_rename_work_files.len() - v.len()),
        entrypoints = post_rename_entrypoints.len(),
        "DirectUnpack archive entrypoint discovery"
    );
    if post_rename_entrypoints.is_empty() {
        if !dry_run_on_non_full_reuse {
            for cand in valid_candidates.into_iter().flatten() {
                cand.set
                    .cleanup_on_disk_with_cache(unpack_staging, du_cache);
            }
        }
        return Ok(DirectUnpackReuseDecision::Fallback {
            reason: if invalidated_by_rar {
                "rar_repair_occurred"
            } else if invalidated_by_par2 || had_any_par2_byte_repair {
                "par2_byte_repair_occurred"
            } else {
                last_invalid_reason
            },
        });
    }

    // Match each post-PAR2 archive entrypoint in deterministic extraction order to at most one
    // validated Direct Unpack set, verifying that every post-PAR2 volume of that RAR set was
    // part of the Direct Unpack set and untouched by repair.
    let mut matched_by_ep_idx: Vec<Option<ValidatedCandidate>> =
        (0..post_rename_entrypoints.len()).map(|_| None).collect();

    for (ep_idx, ep) in post_rename_entrypoints.iter().enumerate() {
        let found_idx = valid_candidates.iter().position(|opt| {
            opt.as_ref()
                .is_some_and(|c| path_matches_path_set(&c.remapped_set, ep))
        });
        let Some(c_idx) = found_idx else {
            continue;
        };
        let cand = valid_candidates[c_idx].take().expect("checked Some");

        let mut volume_set_intact = true;
        if let Some(ep_name) = ep.file_name().and_then(|s| s.to_str()) {
            if let Some((ep_scheme, ep_stem)) = effective_rar_set_key(ep_name) {
                let ep_parent = ep.parent();
                for wf in &post_rename_work_files {
                    if wf.parent() != ep_parent || nzbrush_core::rar_recovery::is_rar_rev_file(wf) {
                        continue;
                    }
                    let Some(wf_name) = wf.file_name().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    if effective_rar_set_key(wf_name).as_ref()
                        == Some(&(ep_scheme, ep_stem.clone()))
                    {
                        let wf_key = norm.key(wf);
                        if byte_repaired_keys.contains(&wf_key)
                            || !path_matches_path_set(&cand.remapped_set, wf)
                        {
                            volume_set_intact = false;
                            break;
                        }
                    }
                }
            }
        }
        if volume_set_intact && need_volume_completeness_probe {
            let started = std::time::Instant::now();
            let discovered =
                discover_rar_volumes_with_passwords(ep, &post_rename_work_files, passwords, None);
            tracing::info!(
                component = "unpack",
                volume_discovery_ms = started.elapsed().as_millis() as u64,
                volumes = discovered.as_ref().map_or(0, Vec::len),
                "DirectUnpack RAR volume rediscovery"
            );
            match discovered {
                Ok(discovered) => {
                    if discovered.is_empty()
                        || discovered.iter().any(|v| {
                            let vk = norm.key(v);
                            byte_repaired_keys.contains(&vk)
                                || !path_matches_path_set(&cand.remapped_set, v)
                        })
                    {
                        volume_set_intact = false;
                    }
                }
                Err(_) => {
                    volume_set_intact = false;
                }
            }
        }

        if !volume_set_intact {
            if dry_run_on_non_full_reuse {
                return Ok(DirectUnpackReuseDecision::Fallback {
                    reason: if had_any_par2_byte_repair {
                        "par2_byte_repair_occurred"
                    } else {
                        "direct_unpack_volume_set_incomplete"
                    },
                });
            }
            cand.set
                .cleanup_on_disk_with_cache(unpack_staging, du_cache);
            invalidated_sets += 1;
            if had_any_par2_byte_repair {
                invalidated_by_par2 = true;
                last_invalid_reason = "par2_byte_repair_occurred";
            }
            continue;
        }

        matched_by_ep_idx[ep_idx] = Some(cand);
    }

    // Any validated candidate that did not match a post-PAR2 archive entrypoint must be discarded.
    for unmatched in valid_candidates.into_iter().flatten() {
        if dry_run_on_non_full_reuse {
            return Ok(DirectUnpackReuseDecision::Fallback {
                reason: "direct_unpack_unmatched_set",
            });
        }
        unmatched
            .set
            .cleanup_on_disk_with_cache(unpack_staging, du_cache);
        invalidated_sets += 1;
    }

    let matched_count = matched_by_ep_idx.iter().filter(|m| m.is_some()).count();
    if matched_count == 0 {
        return Ok(DirectUnpackReuseDecision::Fallback {
            reason: if invalidated_by_rar {
                "rar_repair_occurred"
            } else if invalidated_by_par2 || had_any_par2_byte_repair {
                "par2_byte_repair_occurred"
            } else {
                last_invalid_reason
            },
        });
    }

    let mut all_reusable_remapped_set: HashSet<PathBuf> = HashSet::new();
    for cand in matched_by_ep_idx.iter().flatten() {
        for src in &cand.remapped_sources {
            insert_normalized_path(&mut all_reusable_remapped_set, src.clone());
        }
    }

    let has_unmatched_renamed_archive =
        has_unmatched_renamed_archive_dest(&ordered_renames, &all_reusable_remapped_set);

    let needs_other_rar_recovery = needs_pre_unpack_rar_recovery_excluding(
        &post_rename_work_files,
        &post_rename_entrypoints,
        &all_reusable_remapped_set,
    );

    // Case 1 (`FullReuse`): Every archive entrypoint in `work_dir` is covered by a valid,
    // unmutated Direct Unpack set and no unextracted archive or recovery work remains.
    if matched_count == post_rename_entrypoints.len()
        && invalidated_sets == 0
        && !has_unmatched_renamed_archive
        && !needs_other_rar_recovery
    {
        // If inline Set 0 (`slot_dir == unpack_staging`) is NOT at `ep_idx == 0`, park it into
        // `.du_set_0` first so deterministic `0..post_rename_entrypoints.len()` relocation order
        // produces byte-for-byte identical cross-set collision suffixes to `DirectUnpack OFF`.
        for (ep_idx, opt_cand) in matched_by_ep_idx.iter_mut().enumerate() {
            if ep_idx > 0 {
                if let Some(ref mut cand) = opt_cand {
                    if cand.set.slot_dir == unpack_staging {
                        cand.set.park_inline_root_to_slot_with_cache(
                            unpack_staging,
                            &unpack_staging.join(".du_set_0"),
                            du_cache,
                        )?;
                    }
                }
            }
        }

        let mut merged_files: Vec<PathBuf> = Vec::new();
        let mut merged_sources: Vec<PathBuf> = Vec::new();
        let mut total_collisions = 0usize;
        let mut total_renamed_vols = 0usize;
        let mut first_format = du_rep.format;
        let mut used_password_source: Option<String> = None;
        let mut any_encrypted = false;

        for (ep_idx, opt_cand) in matched_by_ep_idx.into_iter().enumerate() {
            let cand = opt_cand.expect("all entrypoints matched");
            if ep_idx == 0 {
                first_format = cand.set.format;
            }
            if used_password_source.is_none() {
                used_password_source = cand.set.used_password_source.clone();
            }
            any_encrypted |= cand.set.encrypted;
            total_renamed_vols += cand.renamed_volumes;
            for src in cand.remapped_sources {
                if !merged_sources.contains(&src) {
                    merged_sources.push(src);
                }
            }
            if cand.set.slot_dir == unpack_staging {
                total_collisions += cand.set.collision_renames;
                merged_files.extend(cand.set.extracted_files);
            } else {
                let mut slot_rep = ExtractReport {
                    format: cand.set.format,
                    extracted_files: cand.set.extracted_files,
                    corrupt_files: Vec::new(),
                    collision_renames: cand.set.collision_renames,
                    source_volumes: Vec::new(),
                    used_password_source: None,
                    encrypted: cand.set.encrypted,
                    direct_unpack_multiset: None,
                    nested_par2_cache: du_rep.nested_par2_cache.clone(),
                };
                slot_rep.relocate_from_slot_dir_with_desired(
                    &cand.set.slot_dir,
                    unpack_staging,
                    &cand.set.desired_targets,
                )?;
                if cand.set.slot_dir.exists() {
                    let _ = std::fs::remove_dir_all(&cand.set.slot_dir);
                }
                total_collisions += slot_rep.collision_renames;
                merged_files.extend(slot_rep.extracted_files);
            }
        }

        sweep_empty_du_slot_dirs(unpack_staging);
        du_rep.format = first_format;
        du_rep.extracted_files = merged_files;
        du_rep.collision_renames = total_collisions;
        du_rep.source_volumes = merged_sources.clone();
        du_rep.used_password_source = used_password_source;
        du_rep.encrypted = any_encrypted;

        return Ok(DirectUnpackReuseDecision::Reuse {
            remapped_sources: merged_sources,
            renamed_volumes: total_renamed_vols,
        });
    }

    // Case 2 (`PartialReuse`): Park any inline root set into `.du_set_0` so `unpack_staging` root
    // is completely clean for sequential interleaving of reused slots and fresh extractions.
    if dry_run_on_non_full_reuse {
        return Ok(DirectUnpackReuseDecision::Fallback {
            reason: "direct_unpack_partial_reuse_required",
        });
    }
    let mut reusable_sets: Vec<DirectUnpackReusableSet> = Vec::with_capacity(matched_count);
    let mut active_slot_dirs: HashSet<PathBuf> = HashSet::with_capacity(matched_count);

    for (ep_idx, opt_cand) in matched_by_ep_idx.into_iter().enumerate() {
        let Some(mut cand) = opt_cand else {
            continue;
        };
        if cand.set.slot_dir == unpack_staging {
            cand.set.park_inline_root_to_slot_with_cache(
                unpack_staging,
                &unpack_staging.join(".du_set_0"),
                du_cache,
            )?;
        }
        active_slot_dirs.insert(cand.set.slot_dir.clone());
        reusable_sets.push(DirectUnpackReusableSet {
            entrypoint: post_rename_entrypoints[ep_idx].clone(),
            slot_dir: cand.set.slot_dir,
            format: cand.set.format,
            remapped_sources: cand.remapped_sources,
            extracted_files: cand.set.extracted_files,
            desired_targets: cand.set.desired_targets,
            collision_renames: cand.set.collision_renames,
            used_password_source: cand.set.used_password_source,
            encrypted: cand.set.encrypted,
            renamed_volumes: cand.renamed_volumes,
        });
    }

    // Remove any stray root files or orphaned `.du_set_*` dirs outside `active_slot_dirs`.
    if let Ok(entries) = std::fs::read_dir(unpack_staging) {
        for entry in entries.flatten() {
            let p = entry.path();
            if active_slot_dirs.contains(&p) {
                continue;
            }
            if p.is_dir() {
                let _ = std::fs::remove_dir_all(&p);
            } else {
                let _ = std::fs::remove_file(&p);
                if let Some(c) = du_cache {
                    c.lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .invalidate_path(&p);
                }
            }
        }
    }

    Ok(DirectUnpackReuseDecision::PartialReuse {
        reusable_sets,
        invalidated_sets,
    })
}

fn sweep_empty_du_slot_dirs(unpack_staging: &Path) {
    let Ok(entries) = std::fs::read_dir(unpack_staging) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n.starts_with(".du_set_"))
            && p.is_dir()
        {
            let _ = std::fs::remove_dir_all(&p);
        }
    }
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

    let norm = WorkDirPathNormalizer::new(work_dir);
    let unpack_staging_key = norm.key(unpack_staging);
    let mut ordered_renames: Vec<NormalizedRename<'_>> = Vec::new();
    for rrep in par2_repair_reports {
        for (src, dst) in &rrep.zero_copy_renames {
            if let Err(reason) = push_checked_zero_copy_rename(
                &norm,
                unpack_staging,
                &unpack_staging_key,
                src,
                dst,
                &mut ordered_renames,
            ) {
                return Ok(DirectUnpackReuseDecision::Fallback { reason });
            }
        }
    }

    let mut remapped_sources: Vec<PathBuf> = Vec::with_capacity(du_rep.source_volumes.len());
    let mut remapped_entries: Vec<(LogicalPathKey, LogicalPathKey, PathBuf)> =
        Vec::with_capacity(du_rep.source_volumes.len());
    let mut renamed_volumes = 0usize;

    let mut identities = SourceIdentities::default();
    for orig_src in &du_rep.source_volumes {
        let orig_key = norm.key(orig_src);
        let (cur_path, cur_key, was_renamed) =
            match apply_ordered_renames_to_source(orig_src, &orig_key, &ordered_renames) {
                Ok(res) => res,
                Err(reason) => return Ok(DirectUnpackReuseDecision::Fallback { reason }),
            };

        match identities.is_duplicate(&cur_path, &cur_key, &orig_key, remapped_entries.iter()) {
            Ok(true) => continue,
            Ok(false) => {}
            Err(reason) => return Ok(DirectUnpackReuseDecision::Fallback { reason }),
        }
        if was_renamed {
            renamed_volumes += 1;
        }
        remapped_entries.push((orig_key, cur_key, cur_path.clone()));
        remapped_sources.push(cur_path);
    }

    let post_rename_work_files = list_non_meta_files(work_dir)?;
    let started = std::time::Instant::now();
    let reduced = if par2_repair_reports.is_empty()
        && matches!(du_rep.format, ArchiveFormat::Rar4 | ArchiveFormat::Rar5)
    {
        reuse_entrypoint_inputs(&post_rename_work_files, &remapped_sources)
    } else {
        None
    };
    let post_rename_entrypoints = find_archive_entrypoints_for_job(
        reduced.as_deref().unwrap_or(&post_rename_work_files),
        passwords,
        job_name,
    );
    tracing::info!(
        component = "unpack",
        entrypoint_ms = started.elapsed().as_millis() as u64,
        skipped_volume_probes = reduced
            .as_ref()
            .map_or(0, |v| post_rename_work_files.len() - v.len()),
        entrypoints = post_rename_entrypoints.len(),
        "DirectUnpack legacy archive entrypoint discovery"
    );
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

    if has_unmatched_renamed_archive_dest(&ordered_renames, &remapped_set) {
        return Ok(DirectUnpackReuseDecision::Fallback {
            reason: "renamed_archive_not_in_direct_unpack",
        });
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
