use super::fs_ops::{
    collect_damaged_par2_paths, is_par2_file_path, list_non_meta_files,
    sanitize_error_paths_for_config,
};
use crate::scripts::PostProcScriptContext;
use nzbrush_core::archive::{
    detect_archive_format, extract_archive_set_with_options, is_first_rar_volume,
    parse_rar_volume_name, select_7z_entrypoints, ArchiveFormat, ExtractOptions, ExtractOutcome,
    ExtractReport, PasswordCandidate, RarVolumeScheme,
};
use nzbrush_core::config::{Config, PostProcessLevel};
use nzbrush_core::error::{NzbError, Result};
use nzbrush_core::par2::{
    apply_quick_check_ext_ignore, load_par2_files, par2_report_owned_paths,
    repair_par2_set_cancellable, verify_par2_set_phase1_with_threads_cancellable,
    verify_par2_set_phase2_cancellable, verify_par2_set_with_exclusions_and_threads_cancellable,
    verify_par2_set_with_threads_cancellable, Par2RepairReport, Par2Set, Par2VerifyReport,
};
use nzbrush_core::rar_recovery::{attempt_rar_recovery, is_rar_rev_file, RarRecoveryReport};
use nzbrush_core::sorting::collect_files_recursive;
use nzbrush_core::state::{JobRecord, JobStatus, StageLogEntry, StateStore};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

pub(super) fn record_extract_password_meta(
    rep: &ExtractReport,
    passwords: &[PasswordCandidate],
    job_pw: Option<&str>,
    ctx: &mut PostProcScriptContext,
) {
    if rep.encrypted {
        ctx.encrypted = true;
        if ctx.correct_password.is_none() {
            if let Some(ref src) = rep.used_password_source {
                if let Some(cand) = passwords.iter().find(|p| p.source == *src) {
                    ctx.correct_password = Some(cand.value.clone());
                }
            }
        }
        if ctx.correct_password.is_none() {
            ctx.correct_password = job_pw.map(String::from);
        }
    }
}

pub(super) enum NestedPar2Outcome {
    Ok,
    Failed(String),
}

/// Discover, verify, and repair any `.par2` sets extracted inside `unpack_staging` (grouped by
/// parent directory). Tracks `(dir, set_id)` in `processed_sets` so each inner PAR2 set is
/// processed at most once across recursive unpack rounds.
#[allow(clippy::too_many_arguments)]
pub(super) async fn run_nested_par2_verify_and_repair(
    cfg: &Config,
    store: &Arc<StateStore>,
    job: &mut JobRecord,
    unpack_staging: &Path,
    processed_sets: &mut HashSet<(PathBuf, [u8; 16])>,
    par2_verify_reports: &mut Vec<Par2VerifyReport>,
    par2_repair_reports: &mut Vec<Par2RepairReport>,
    stages: &mut Vec<StageLogEntry>,
    partial_broken_reasons: &mut Vec<String>,
    partial_broken_pp_status: &mut i32,
    broken_output_files: &mut HashSet<PathBuf>,
    cancel: &Arc<AtomicBool>,
) -> Result<NestedPar2Outcome> {
    if cancel.load(Ordering::Relaxed) {
        return Err(NzbError::Cancelled);
    }

    let all_files = collect_files_recursive(unpack_staging)?;
    let mut par2_by_dir: BTreeMap<PathBuf, Vec<PathBuf>> = BTreeMap::new();
    for f in all_files {
        let lower = f
            .file_name()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if lower.ends_with(".par2") {
            let parent = f.parent().unwrap_or(unpack_staging).to_path_buf();
            par2_by_dir.entry(parent).or_default().push(f);
        }
    }

    if par2_by_dir.is_empty() {
        return Ok(NestedPar2Outcome::Ok);
    }

    let mut nested_actions: Vec<String> = Vec::new();
    for (dir, mut par2_paths) in par2_by_dir {
        if cancel.load(Ordering::Relaxed) {
            return Err(NzbError::Cancelled);
        }
        par2_paths.sort();
        let par2_paths_load = par2_paths.clone();
        let load_res = tokio::task::spawn_blocking(move || load_par2_files(&par2_paths_load))
            .await
            .map_err(|je| NzbError::Par2(format!("Nested PAR2 loader worker panicked: {je}")))?;
        let mut sets = match load_res {
            Ok(s) => s,
            Err(e) => {
                let msg =
                    sanitize_error_paths_for_config(&format!("Nested PAR2 load failed: {e}"), cfg);
                if cfg.keep_broken_archives {
                    let warn_msg = format!("{msg}; continuing due to keep_broken_archives");
                    nested_actions.push(warn_msg.clone());
                    let _ = store.record_warning("WARNING", &warn_msg);
                    partial_broken_reasons.push(msg);
                    *partial_broken_pp_status |= 1;
                    continue;
                }
                nested_actions.push(msg.clone());
                stages.push(StageLogEntry {
                    name: "Repair".into(),
                    actions: nested_actions,
                });
                return Ok(NestedPar2Outcome::Failed(msg));
            }
        };

        let mut set_ids: Vec<[u8; 16]> = sets
            .keys()
            .copied()
            .filter(|sid| !processed_sets.contains(&(dir.clone(), *sid)))
            .collect();
        if set_ids.is_empty() {
            continue;
        }
        set_ids.sort();

        let mut all_dir_sets_ok = true;
        let mut dir_rar_recovery_attempted = false;
        let full_md5 = cfg.par2_full_md5_verify;
        let par2_verify_threads = cfg.par2_threads;
        let multi_set = set_ids.len() > 1;
        let mut prepared_inner: Vec<([u8; 16], Par2Set, Par2VerifyReport)> =
            Vec::with_capacity(set_ids.len());
        let mut owned_by_set: HashMap<[u8; 16], Vec<PathBuf>> = HashMap::new();

        if multi_set {
            for &sid in &set_ids {
                if cancel.load(Ordering::Relaxed) {
                    return Err(NzbError::Cancelled);
                }
                processed_sets.insert((dir.clone(), sid));
                let set = sets.remove(&sid).unwrap();
                let dir_v = dir.clone();
                let cancel_v = Arc::clone(cancel);
                let (set, vrep) = tokio::task::spawn_blocking(move || {
                    let vrep = verify_par2_set_phase1_with_threads_cancellable(
                        &set,
                        &dir_v,
                        None,
                        full_md5,
                        par2_verify_threads,
                        Some(&cancel_v),
                    )?;
                    Ok::<_, NzbError>((set, vrep))
                })
                .await
                .map_err(|je| {
                    NzbError::Par2(format!("Nested PAR2 verify worker panicked: {je}"))
                })??;
                let owned = par2_report_owned_paths(&dir, &vrep);
                if !owned.is_empty() {
                    owned_by_set.insert(sid, owned);
                }
                prepared_inner.push((sid, set, vrep));
            }
        } else {
            for &sid in &set_ids {
                if cancel.load(Ordering::Relaxed) {
                    return Err(NzbError::Cancelled);
                }
                processed_sets.insert((dir.clone(), sid));
                let set = sets.remove(&sid).unwrap();
                let dir_v = dir.clone();
                let cancel_v = Arc::clone(cancel);
                let (set, vrep) = tokio::task::spawn_blocking(move || {
                    let vrep = verify_par2_set_with_threads_cancellable(
                        &set,
                        &dir_v,
                        None,
                        full_md5,
                        par2_verify_threads,
                        Some(&cancel_v),
                    )?;
                    Ok::<_, NzbError>((set, vrep))
                })
                .await
                .map_err(|je| {
                    NzbError::Par2(format!("Nested PAR2 verify worker panicked: {je}"))
                })??;
                prepared_inner.push((sid, set, vrep));
            }
        }

        for (sid, mut set, mut vrep) in prepared_inner {
            if cancel.load(Ordering::Relaxed) {
                return Err(NzbError::Cancelled);
            }
            if multi_set && vrep.needs_repair {
                let mut exclude_extra: HashSet<PathBuf> = HashSet::new();
                for (other_sid, paths) in &owned_by_set {
                    if *other_sid != sid {
                        exclude_extra.extend(paths.iter().cloned());
                    }
                }
                let dir_v = dir.clone();
                let cancel_v = Arc::clone(cancel);
                let (s2, v2) = tokio::task::spawn_blocking(move || {
                    verify_par2_set_phase2_cancellable(
                        &set,
                        &dir_v,
                        &mut vrep,
                        &exclude_extra,
                        Some(&cancel_v),
                    )?;
                    Ok::<_, NzbError>((set, vrep))
                })
                .await
                .map_err(|je| {
                    NzbError::Par2(format!("Nested PAR2 Phase 2 worker panicked: {je}"))
                })??;
                set = s2;
                vrep = v2;
            }

            nested_actions.push(format!(
                "Nested PAR2 set {}: {}/{} slices valid (reread={}B)",
                &vrep.set_id[..8],
                vrep.valid_slices,
                vrep.total_slices,
                vrep.disk_reread_bytes
            ));

            if let Some(ignored_res) =
                apply_quick_check_ext_ignore(&mut vrep, &cfg.quick_check_ext_ignore)
            {
                let suffix = if ignored_res.non_ignored_needs_reconstruction {
                    "renaming/realigning intact non-ignored files"
                } else {
                    "all non-ignored files intact, skipping repair"
                };
                nested_actions.push(format!(
                    "Nested PAR2 set {}: skipped {} missing/damaged ignored file(s) ({}) via quick_check_ext_ignore; {}",
                    &vrep.set_id[..8],
                    ignored_res.skipped_files.len(),
                    ignored_res.skipped_files.join(", "),
                    suffix
                ));
            }

            if vrep.needs_repair {
                // If nested PAR2 alone lacks blocks, try nested RAR RR / `.rev` if present.
                if !vrep.repairable && !dir_rar_recovery_attempted {
                    let dir_files = list_non_meta_files(&dir)?;
                    let rar_cands = collect_rar_candidates(&dir_files);
                    let has_rev = dir_files.iter().any(|p| is_rar_rev_file(p));
                    if has_rev || !rar_cands.is_empty() {
                        dir_rar_recovery_attempted = true;
                        let rrep = run_rar_recovery_in_dir(&dir, rar_cands, cancel).await?;
                        if rrep.did_repair() {
                            for act in &rrep.actions {
                                nested_actions.push(sanitize_error_paths_for_config(act, cfg));
                            }
                            let mut exclude_extra: HashSet<PathBuf> = HashSet::new();
                            for (other_sid, paths) in &owned_by_set {
                                if *other_sid != sid {
                                    exclude_extra.extend(paths.iter().cloned());
                                }
                            }
                            let dir_v2 = dir.clone();
                            let cancel_v2 = Arc::clone(cancel);
                            let (re_set, re_vrep) = tokio::task::spawn_blocking(move || {
                                let rv = verify_par2_set_with_exclusions_and_threads_cancellable(
                                    &set,
                                    &dir_v2,
                                    None,
                                    full_md5,
                                    &exclude_extra,
                                    par2_verify_threads,
                                    Some(&cancel_v2),
                                )?;
                                Ok::<_, NzbError>((set, rv))
                            })
                            .await
                            .map_err(|je| {
                                NzbError::Par2(format!("Nested PAR2 verify worker panicked: {je}"))
                            })??;
                            set = re_set;
                            vrep = re_vrep;
                            if let Some(ignored_res) =
                                apply_quick_check_ext_ignore(&mut vrep, &cfg.quick_check_ext_ignore)
                            {
                                let suffix = if ignored_res.non_ignored_needs_reconstruction {
                                    "renaming/realigning intact non-ignored files"
                                } else {
                                    "all non-ignored files intact, skipping repair"
                                };
                                nested_actions.push(format!(
                                    "Nested PAR2 set {}: skipped {} missing/damaged ignored file(s) ({}) via quick_check_ext_ignore; {}",
                                    &vrep.set_id[..8],
                                    ignored_res.skipped_files.len(),
                                    ignored_res.skipped_files.join(", "),
                                    suffix
                                ));
                            }
                        }
                    }
                }

                if vrep.needs_repair && !vrep.repairable {
                    let msg = format!(
                        "Nested PAR2 repair failed for set {}: need {} blocks, only {} available",
                        &vrep.set_id[..8],
                        vrep.missing_or_damaged_slices,
                        vrep.available_recovery_slices
                    );
                    if cfg.keep_broken_archives {
                        let warn_msg = format!("{msg}; continuing due to keep_broken_archives");
                        nested_actions.push(warn_msg.clone());
                        let _ = store.record_warning("WARNING", &warn_msg);
                        partial_broken_reasons.push(msg);
                        *partial_broken_pp_status |= 1;
                        collect_damaged_par2_paths(&dir, &vrep, broken_output_files);
                        par2_verify_reports.push(vrep);
                        all_dir_sets_ok = false;
                        continue;
                    }
                    nested_actions.push(msg.clone());
                    stages.push(StageLogEntry {
                        name: "Repair".into(),
                        actions: nested_actions,
                    });
                    par2_verify_reports.push(vrep);
                    return Ok(NestedPar2Outcome::Failed(msg));
                }

                if vrep.needs_repair {
                    if job.status != JobStatus::Repairing {
                        job.status = JobStatus::Repairing;
                        let _ = store.update_job(job);
                    }
                    let dir_rep = dir.clone();
                    let par2_inplace = cfg.par2_inplace;
                    let par2_threads = cfg.par2_threads;
                    let par2_memory_mb = cfg.par2_memory_mb;
                    let cancel_rep = Arc::clone(cancel);
                    let (repaired_vrep, rrep) = tokio::task::spawn_blocking(move || {
                        let rrep = repair_par2_set_cancellable(
                            &set,
                            &dir_rep,
                            &vrep,
                            par2_inplace,
                            par2_threads,
                            par2_memory_mb,
                            Some(&cancel_rep),
                        )?;
                        Ok::<_, NzbError>((vrep, rrep))
                    })
                    .await
                    .map_err(|je| {
                        NzbError::Par2(format!("Nested PAR2 repair worker panicked: {je}"))
                    })??;
                    if job.status != JobStatus::Unpacking {
                        job.status = JobStatus::Unpacking;
                        let _ = store.update_job(job);
                    }
                    vrep = repaired_vrep;
                    let total_read_bytes =
                        vrep.disk_reread_bytes.saturating_add(rrep.disk_read_bytes);
                    if rrep.repaired_slices == 0 && !rrep.repaired_files.is_empty() {
                        nested_actions.push(format!(
                            "Nested PAR2 reconstructed/realigned {:?} (0 recovery slices needed, repair_read={}B, total_reread={}B)",
                            rrep.repaired_files,
                            rrep.disk_read_bytes,
                            total_read_bytes
                        ));
                    } else {
                        nested_actions.push(format!(
                            "Nested PAR2 repaired {} slice(s) in-place={} across {:?} (repair_read={}B, total_reread={}B)",
                            rrep.repaired_slices,
                            rrep.in_place,
                            rrep.repaired_files,
                            rrep.disk_read_bytes,
                            total_read_bytes
                        ));
                    }
                    par2_repair_reports.push(rrep);
                }
            }

            par2_verify_reports.push(vrep);
        }

        // Remove verified/repaired nested `.par2` metadata files so they do not clutter published output.
        if all_dir_sets_ok && job.pp_level.as_i32() >= PostProcessLevel::Unpack.as_i32() {
            for p in &par2_paths {
                let _ = std::fs::remove_file(p);
            }
        }
    }

    if !nested_actions.is_empty() {
        stages.push(StageLogEntry {
            name: "Repair".into(),
            actions: nested_actions,
        });
    }

    Ok(NestedPar2Outcome::Ok)
}

pub(super) async fn run_extract_in_blocking(
    arch: &Path,
    all_files: &[PathBuf],
    dest_dir: &Path,
    extract_opts: ExtractOptions,
    passwords: &[PasswordCandidate],
    cancel: &Arc<AtomicBool>,
) -> Result<ExtractOutcome> {
    let arch_c = arch.to_path_buf();
    let files_c = all_files.to_vec();
    let dest_c = dest_dir.to_path_buf();
    let passwords_c = passwords.to_vec();
    let cancel_c = Arc::clone(cancel);
    tokio::task::spawn_blocking(move || {
        extract_archive_set_with_options(
            &arch_c,
            &files_c,
            &dest_c,
            extract_opts,
            &passwords_c,
            Some(&cancel_c),
        )
    })
    .await
    .map_err(|je| NzbError::Archive(format!("Unpack worker panicked: {je}")))?
}

pub(super) async fn run_rar_recovery_in_dir(
    dir: &Path,
    candidate_files: Vec<PathBuf>,
    cancel: &Arc<AtomicBool>,
) -> Result<RarRecoveryReport> {
    if cancel.load(Ordering::Relaxed) {
        return Err(NzbError::Cancelled);
    }
    let dir_c = dir.to_path_buf();
    let cancel_c = Arc::clone(cancel);
    tokio::task::spawn_blocking(move || {
        attempt_rar_recovery(&dir_c, &candidate_files, Some(&cancel_c))
    })
    .await
    .map_err(|je| NzbError::Archive(format!("RAR recovery worker panicked: {je}")))?
}

fn is_rar_candidate_file(path: &Path) -> bool {
    if is_rar_rev_file(path) {
        return false;
    }
    let lower = path
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if lower.ends_with(".rar") {
        return true;
    }
    if lower.len() > 4 {
        let b = lower.as_bytes();
        let dot = lower.len() - 4;
        if b[dot] == b'.'
            && (b'r'..=b'z').contains(&b[dot + 1])
            && b[dot + 2].is_ascii_digit()
            && b[dot + 3].is_ascii_digit()
        {
            return true;
        }
    }
    matches!(
        detect_archive_format(path),
        Some(ArchiveFormat::Rar4 | ArchiveFormat::Rar5)
    )
}

pub(super) fn collect_rar_candidates(files: &[PathBuf]) -> Vec<PathBuf> {
    files
        .iter()
        .filter(|p| is_rar_candidate_file(p))
        .cloned()
        .collect()
}

fn extract_rev_base_stem(path: &Path) -> Option<String> {
    if !is_rar_rev_file(path) {
        return None;
    }
    let lower = path
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let without_rev = lower.strip_suffix(".rev")?;
    if let Some(idx) = without_rev.rfind(".part") {
        let num = &without_rev[idx + 5..];
        if !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit()) {
            return Some(without_rev[..idx].to_string());
        }
    }
    if let Some(idx) = without_rev.rfind('.') {
        let num = &without_rev[idx + 1..];
        if !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit()) {
            return Some(without_rev[..idx].to_string());
        }
    }
    Some(without_rev.to_string())
}

fn extract_rar_entrypoint_stem(path: &Path) -> Option<String> {
    let lower = path
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    parse_rar_volume_name(&lower).map(|v| v.stem.to_string())
}

pub(super) fn needs_pre_unpack_rar_recovery(files: &[PathBuf], entrypoints: &[PathBuf]) -> bool {
    // 1. Any `.rar` file whose magic signature itself is corrupted (unrecognized by magic probe),
    //    or a legacy `.r00`..`.z99` volume with an unrecognized signature whose set still has a
    //    recognizable RAR volume. The set check keeps PAR2 or unrelated data that obfuscated
    //    posts name with the same suffixes from triggering recovery.
    let mut legacy_rar_stems: HashSet<String> = HashSet::new();
    let mut legacy_corrupt_stems: Vec<String> = Vec::new();
    for p in files {
        let lower = p
            .file_name()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        let Some(vol) = parse_rar_volume_name(&lower) else {
            if lower.ends_with(".rar") && detect_archive_format(p).is_none() {
                return true;
            }
            continue;
        };
        let fmt = detect_archive_format(p);
        if lower.ends_with(".rar") && fmt.is_none() {
            return true;
        }
        if vol.scheme != RarVolumeScheme::Legacy {
            continue;
        }
        if matches!(fmt, Some(ArchiveFormat::Rar4 | ArchiveFormat::Rar5)) {
            legacy_rar_stems.insert(vol.stem.to_string());
        } else if fmt.is_none() && vol.order > 0 && !is_par2_file_path(p) {
            legacy_corrupt_stems.push(vol.stem.to_string());
        }
    }
    if legacy_corrupt_stems
        .iter()
        .any(|stem| legacy_rar_stems.contains(stem))
    {
        return true;
    }

    // 2. Any `.rev` volume whose archive set is missing its first `.rar` entrypoint.
    let ep_stems: HashSet<String> = entrypoints
        .iter()
        .filter(|p| {
            matches!(
                detect_archive_format(p),
                Some(ArchiveFormat::Rar4 | ArchiveFormat::Rar5)
            )
        })
        .filter_map(|p| extract_rar_entrypoint_stem(p))
        .collect();

    files
        .iter()
        .filter_map(|p| extract_rev_base_stem(p))
        .any(|stem| !ep_stems.contains(&stem))
}

/// Find archive entrypoints (skipping non-first RAR and split 7z volumes so each
/// multi-volume set is unpacked once with consistent rules for outer and recursive unpack).
pub(super) fn find_archive_entrypoints(files: &[PathBuf]) -> Vec<PathBuf> {
    let mut sevenz_all = Vec::new();
    for f in files {
        if matches!(detect_archive_format(f), Some(ArchiveFormat::SevenZ)) {
            sevenz_all.push(f.clone());
        }
    }
    let sevenz_selected: HashSet<PathBuf> =
        select_7z_entrypoints(&sevenz_all).into_iter().collect();

    let mut out = Vec::new();
    let mut seen_rar_sets: HashSet<String> = HashSet::new();
    let mut seen_sevenz: HashSet<PathBuf> = HashSet::new();
    for f in files {
        let Some(fmt) = detect_archive_format(f) else {
            continue;
        };
        match fmt {
            ArchiveFormat::Rar4 | ArchiveFormat::Rar5 => {
                if is_first_rar_volume(f) {
                    let key = f.to_string_lossy().into_owned();
                    if seen_rar_sets.insert(key) {
                        out.push(f.clone());
                    }
                }
            }
            ArchiveFormat::SevenZ => {
                if sevenz_selected.contains(f) && seen_sevenz.insert(f.clone()) {
                    out.push(f.clone());
                }
            }
            _ => out.push(f.clone()),
        }
    }
    out
}
