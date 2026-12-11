use super::fs_ops::{
    collect_damaged_par2_paths, is_par2_file_path, list_non_meta_files,
    sanitize_error_paths_for_config,
};
use super::{
    format_capped_list, log_par2_set_verification, log_quick_check_ext_ignore_not_applied,
    map_par2_index_files,
};
use crate::scripts::PostProcScriptContext;
use nzbrush_core::archive::{
    detect_archive_format, extract_archive_set_with_options, parse_rar_volume_name,
    select_7z_entrypoints, select_rar_entrypoints_with_passwords, strip_dedup_numeric_suffix,
    ArchiveFormat, ExtractOptions, ExtractOutcome, ExtractReport, PasswordCandidate,
    RarVolumeScheme,
};
use nzbrush_core::config::{Config, PostProcessLevel};
use nzbrush_core::error::{NzbError, Result};
use nzbrush_core::par2::{
    apply_quick_check_ext_ignore, load_par2_files, par2_report_owned_paths,
    repair_par2_set_cancellable, safe_par2_target_path,
    verify_par2_set_phase1_with_threads_cancellable, verify_par2_set_phase2_cancellable,
    verify_par2_set_with_exclusions_and_threads_cancellable,
    verify_par2_set_with_threads_cancellable, Par2RepairReport, Par2Set, Par2VerifyReport,
};
use nzbrush_core::rar_recovery::{attempt_rar_recovery, is_rar_rev_file, RarRecoveryReport};
use nzbrush_core::sorting::collect_files_recursive;
use nzbrush_core::state::{JobRecord, JobStatus, StageLogEntry, StateStore};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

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

#[derive(Debug, Default)]
pub(super) struct NestedPar2Mutations {
    /// Paths intentionally deleted or renamed away by nested PAR2 (cleaned `.par2` files,
    /// zero-copy rename sources, consumed misnamed extra sources).
    pub removed_paths: Vec<PathBuf>,
    /// Canonical paths newly created or renamed into place by nested PAR2 or nested RAR recovery.
    pub added_paths: Vec<PathBuf>,
}

pub(super) enum NestedPar2Outcome {
    Ok(NestedPar2Mutations),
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
        return Ok(NestedPar2Outcome::Ok(NestedPar2Mutations::default()));
    }

    let total_nested_par2_files: usize = par2_by_dir.values().map(Vec::len).sum();
    tracing::info!(
        component = "par2",
        nzo_id = %job.nzo_id,
        dirs = par2_by_dir.len(),
        par2_files = total_nested_par2_files,
        "Nested PAR2 files discovered inside unpack staging"
    );

    let mut nested_actions: Vec<String> = Vec::new();
    let mut mutations = NestedPar2Mutations::default();
    for (dir, mut par2_paths) in par2_by_dir {
        if cancel.load(Ordering::Relaxed) {
            return Err(NzbError::Cancelled);
        }
        par2_paths.sort();
        let dir_rel = dir
            .strip_prefix(unpack_staging)
            .ok()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| ".".to_string());
        let index_file_map = map_par2_index_files(&par2_paths);
        let par2_paths_load = par2_paths.clone();
        let span = tracing::Span::current();
        let load_res = tokio::task::spawn_blocking(move || {
            let _enter = span.enter();
            load_par2_files(&par2_paths_load)
        })
        .await
        .map_err(|je| NzbError::Par2(format!("Nested PAR2 loader worker panicked: {je}")))?;
        let mut sets = match load_res {
            Ok(s) => s,
            Err(e) => {
                let msg =
                    sanitize_error_paths_for_config(&format!("Nested PAR2 load failed: {e}"), cfg);
                tracing::warn!(
                    component = "par2",
                    nzo_id = %job.nzo_id,
                    dir = %dir_rel,
                    error = %msg,
                    keep_broken_archives = cfg.keep_broken_archives,
                    "Nested PAR2 load failed"
                );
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
        let mut prepared_inner: Vec<([u8; 16], Par2Set, Par2VerifyReport, u64)> =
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
                let verify_start = Instant::now();
                let span = tracing::Span::current();
                let (set, vrep) = tokio::task::spawn_blocking(move || {
                    let _enter = span.enter();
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
                let phase1_ms = verify_start.elapsed().as_millis() as u64;
                let owned = par2_report_owned_paths(&dir, &vrep);
                if !owned.is_empty() {
                    owned_by_set.insert(sid, owned);
                }
                prepared_inner.push((sid, set, vrep, phase1_ms));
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
                let verify_start = Instant::now();
                let span = tracing::Span::current();
                let (set, vrep) = tokio::task::spawn_blocking(move || {
                    let _enter = span.enter();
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
                let elapsed_ms = verify_start.elapsed().as_millis() as u64;
                prepared_inner.push((sid, set, vrep, elapsed_ms));
            }
        }

        for (sid, mut set, mut vrep, mut verify_elapsed_ms) in prepared_inner {
            if cancel.load(Ordering::Relaxed) {
                return Err(NzbError::Cancelled);
            }
            let index_file = index_file_map
                .get(&sid)
                .cloned()
                .unwrap_or_else(|| format!("{}.par2", &vrep.set_id[..8]));
            if multi_set && vrep.needs_repair {
                let mut exclude_extra: HashSet<PathBuf> = HashSet::new();
                for (other_sid, paths) in &owned_by_set {
                    if *other_sid != sid {
                        exclude_extra.extend(paths.iter().cloned());
                    }
                }
                let dir_v = dir.clone();
                let cancel_v = Arc::clone(cancel);
                let phase2_start = Instant::now();
                let span = tracing::Span::current();
                let (s2, v2) = tokio::task::spawn_blocking(move || {
                    let _enter = span.enter();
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
                verify_elapsed_ms =
                    verify_elapsed_ms.saturating_add(phase2_start.elapsed().as_millis() as u64);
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
                let decision = if ignored_res.non_ignored_needs_reconstruction {
                    "realign_only"
                } else {
                    "skip_repair"
                };
                tracing::info!(
                    component = "par2",
                    nzo_id = %job.nzo_id,
                    scope = "nested",
                    dir = %dir_rel,
                    set_id = %&vrep.set_id[..8],
                    index_file = %index_file,
                    skipped_files = %format_capped_list(&ignored_res.skipped_files, 15),
                    decision,
                    "Nested PAR2 quick_check_ext_ignore applied"
                );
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
            } else {
                log_quick_check_ext_ignore_not_applied(
                    &job.nzo_id,
                    "nested",
                    &vrep,
                    &cfg.quick_check_ext_ignore,
                );
            }

            log_par2_set_verification(
                &job.nzo_id,
                "nested",
                &index_file,
                &set,
                &vrep,
                &dir,
                &cfg.quick_check_ext_ignore,
                verify_elapsed_ms,
            );

            if vrep.needs_repair {
                // If nested PAR2 alone lacks blocks, try nested RAR RR / `.rev` if present.
                if !vrep.repairable && !dir_rar_recovery_attempted {
                    let dir_files = list_non_meta_files(&dir)?;
                    let rar_cands = collect_rar_candidates(&dir_files);
                    let has_rev = dir_files.iter().any(|p| is_rar_rev_file(p));
                    if has_rev || !rar_cands.is_empty() {
                        dir_rar_recovery_attempted = true;
                        tracing::info!(
                            component = "unpack",
                            nzo_id = %job.nzo_id,
                            trigger = "nested_par2_shortfall",
                            dir = %dir_rel,
                            set_id = %&vrep.set_id[..8],
                            has_rev,
                            rar_candidates = rar_cands.len(),
                            "Attempting nested RAR .rev/RR recovery before declaring nested PAR2 unrepairable"
                        );
                        let rrep = run_rar_recovery_in_dir(&dir, rar_cands, cancel).await?;
                        if rrep.did_repair() {
                            for name in &rrep.reconstructed_volumes {
                                mutations.added_paths.push(dir.join(name));
                            }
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
                            let reverify_start = Instant::now();
                            let span = tracing::Span::current();
                            let (re_set, re_vrep) = tokio::task::spawn_blocking(move || {
                                let _enter = span.enter();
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
                            log_par2_set_verification(
                                &job.nzo_id,
                                "nested_after_rar_recovery",
                                &index_file,
                                &set,
                                &vrep,
                                &dir,
                                &cfg.quick_check_ext_ignore,
                                reverify_start.elapsed().as_millis() as u64,
                            );
                        }
                    }
                }

                if vrep.needs_repair && !vrep.repairable {
                    let shortfall_slices = vrep
                        .missing_or_damaged_slices
                        .saturating_sub(vrep.available_recovery_slices);
                    if cfg.keep_broken_archives {
                        tracing::warn!(
                            component = "par2",
                            nzo_id = %job.nzo_id,
                            scope = "nested",
                            dir = %dir_rel,
                            set_id = %&vrep.set_id[..8],
                            index_file = %index_file,
                            needed_slices = vrep.missing_or_damaged_slices,
                            available_slices = vrep.available_recovery_slices,
                            shortfall_slices,
                            keep_broken_archives = cfg.keep_broken_archives,
                            "Nested PAR2 set unrepairable; continuing due to keep_broken_archives"
                        );
                    } else {
                        tracing::error!(
                            component = "par2",
                            nzo_id = %job.nzo_id,
                            scope = "nested",
                            dir = %dir_rel,
                            set_id = %&vrep.set_id[..8],
                            index_file = %index_file,
                            needed_slices = vrep.missing_or_damaged_slices,
                            available_slices = vrep.available_recovery_slices,
                            shortfall_slices,
                            keep_broken_archives = cfg.keep_broken_archives,
                            "Nested PAR2 set unrepairable"
                        );
                    }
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
                    let repair_start = Instant::now();
                    tracing::info!(
                        component = "par2",
                        nzo_id = %job.nzo_id,
                        scope = "nested",
                        dir = %dir_rel,
                        set_id = %&vrep.set_id[..8],
                        index_file = %index_file,
                        needed_slices = vrep.missing_or_damaged_slices,
                        available_slices = vrep.available_recovery_slices,
                        threads = par2_threads,
                        in_place = par2_inplace,
                        "Nested PAR2 repair started"
                    );
                    let span = tracing::Span::current();
                    let (repaired_vrep, rrep) = tokio::task::spawn_blocking(move || {
                        let _enter = span.enter();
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
                    let repair_elapsed_ms = repair_start.elapsed().as_millis() as u64;
                    if job.status != JobStatus::Unpacking {
                        job.status = JobStatus::Unpacking;
                        let _ = store.update_job(job);
                    }
                    vrep = repaired_vrep;
                    tracing::info!(
                        component = "par2",
                        nzo_id = %job.nzo_id,
                        scope = "nested",
                        dir = %dir_rel,
                        set_id = %&vrep.set_id[..8],
                        repaired_slices = rrep.repaired_slices,
                        repaired_files = %format_capped_list(&rrep.repaired_files, 15),
                        in_place = rrep.in_place,
                        verified_after_repair = rrep.verified_after_repair,
                        disk_read_bytes = rrep.disk_read_bytes,
                        elapsed_ms = repair_elapsed_ms,
                        "Nested PAR2 repair finished"
                    );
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
                    for (src, dst) in &rrep.zero_copy_renames {
                        mutations.removed_paths.push(src.clone());
                        mutations.added_paths.push(dst.clone());
                    }
                    for extra in &rrep.removed_extra_sources {
                        mutations.removed_paths.push(extra.clone());
                    }
                    for fname in &rrep.repaired_files {
                        if let Ok(target) = safe_par2_target_path(&dir, fname) {
                            mutations.added_paths.push(target);
                        }
                    }
                    par2_repair_reports.push(rrep);
                }
            }

            par2_verify_reports.push(vrep);
        }

        // Remove verified/repaired nested `.par2` metadata files so they do not clutter published output.
        if all_dir_sets_ok && job.pp_level.as_i32() >= PostProcessLevel::Unpack.as_i32() {
            for p in &par2_paths {
                if std::fs::remove_file(p).is_ok() {
                    mutations.removed_paths.push(p.clone());
                }
            }
        }
    }

    if !nested_actions.is_empty() {
        stages.push(StageLogEntry {
            name: "Repair".into(),
            actions: nested_actions,
        });
    }

    Ok(NestedPar2Outcome::Ok(mutations))
}

pub(super) async fn run_extract_in_blocking(
    arch: &Path,
    all_files: &[PathBuf],
    dest_dir: &Path,
    extract_opts: ExtractOptions,
    passwords: &[PasswordCandidate],
    cancel: &Arc<AtomicBool>,
) -> Result<ExtractOutcome> {
    let arch_name = arch
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| arch.display().to_string());
    let dest_name = dest_dir
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| dest_dir.display().to_string());
    tracing::debug!(
        component = "unpack",
        archive = %arch_name,
        dest = %dest_name,
        flat = extract_opts.flat,
        keep_broken = extract_opts.keep_broken,
        password_candidates = passwords.len(),
        "Starting archive extraction in blocking worker"
    );
    let arch_c = arch.to_path_buf();
    let files_c = all_files.to_vec();
    let dest_c = dest_dir.to_path_buf();
    let passwords_c = passwords.to_vec();
    let cancel_c = Arc::clone(cancel);
    let span = tracing::Span::current();
    tokio::task::spawn_blocking(move || {
        let _enter = span.enter();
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
    let dir_name = dir
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| dir.display().to_string());
    let candidate_count = candidate_files.len();
    tracing::info!(
        component = "unpack",
        dir = %dir_name,
        rar_candidates = candidate_count,
        "Running RAR .rev / recovery record repair"
    );
    let start = Instant::now();
    let dir_c = dir.to_path_buf();
    let cancel_c = Arc::clone(cancel);
    let span = tracing::Span::current();
    let res = tokio::task::spawn_blocking(move || {
        let _enter = span.enter();
        attempt_rar_recovery(&dir_c, &candidate_files, Some(&cancel_c))
    })
    .await
    .map_err(|je| NzbError::Archive(format!("RAR recovery worker panicked: {je}")))?;
    let elapsed_ms = start.elapsed().as_millis() as u64;
    match &res {
        Ok(rep) if rep.did_repair() => {
            tracing::info!(
                component = "unpack",
                dir = %dir_name,
                repaired_volumes = rep.repaired_volumes.len(),
                reconstructed_volumes = rep.reconstructed_volumes.len(),
                repaired_sectors = rep.repaired_sectors,
                elapsed_ms,
                "RAR .rev / recovery record repair succeeded"
            );
        }
        Ok(rep) => {
            tracing::warn!(
                component = "unpack",
                dir = %dir_name,
                repaired_volumes = 0usize,
                reconstructed_volumes = 0usize,
                repaired_sectors = rep.repaired_sectors,
                elapsed_ms,
                "RAR .rev / recovery record repair did not repair any volume"
            );
        }
        Err(NzbError::Cancelled) => {}
        Err(e) => {
            tracing::warn!(
                component = "unpack",
                dir = %dir_name,
                error = %e,
                elapsed_ms,
                "RAR .rev / recovery record repair failed"
            );
        }
    }
    res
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

fn extract_rar_entrypoint_stems(path: &Path) -> Vec<String> {
    let lower = path
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let mut out = Vec::new();
    if let Some(v) = parse_rar_volume_name(&lower) {
        out.push(v.stem.to_string());
    }
    if let Some((base, _)) = strip_dedup_numeric_suffix(&lower) {
        if let Some(v) = parse_rar_volume_name(&base) {
            let stem = v.stem.to_string();
            if !out.contains(&stem) {
                out.push(stem);
            }
        }
    }
    out
}

pub(super) fn needs_pre_unpack_rar_recovery(files: &[PathBuf], entrypoints: &[PathBuf]) -> bool {
    // Pre-index valid-magic RAR files (and their unsuffixed bases when dedup-suffixed) per parent
    // directory so a damaged redundant duplicate (`nr.part2.1.rar` when `nr.part2.rar` is intact)
    // or a damaged primary rescued by an intact duplicate (`nr.part2.rar` when `nr.part2.1.rar`
    // has valid magic) does not falsely burn the one-shot pre-unpack RAR recovery attempt.
    let mut valid_rar_by_dir_lower: HashSet<(PathBuf, String)> = HashSet::new();
    let mut valid_rar_stripped_bases: HashSet<(PathBuf, String)> = HashSet::new();
    for p in files {
        let fmt = detect_archive_format(p);
        if matches!(fmt, Some(ArchiveFormat::Rar4 | ArchiveFormat::Rar5)) {
            let parent = p.parent().unwrap_or_else(|| Path::new("")).to_path_buf();
            let lower = p
                .file_name()
                .map(|s| s.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            if let Some((base_lower, _)) = strip_dedup_numeric_suffix(&lower) {
                valid_rar_stripped_bases.insert((parent.clone(), base_lower));
            }
            valid_rar_by_dir_lower.insert((parent, lower));
        }
    }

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
        let parent = p.parent().unwrap_or_else(|| Path::new("")).to_path_buf();
        let has_valid_dedup_counterpart = || -> bool {
            if let Some((base_lower, _)) = strip_dedup_numeric_suffix(&lower) {
                if valid_rar_by_dir_lower.contains(&(parent.clone(), base_lower)) {
                    return true;
                }
            }
            valid_rar_stripped_bases.contains(&(parent.clone(), lower.clone()))
        };

        let Some(vol) = parse_rar_volume_name(&lower) else {
            if lower.ends_with(".rar")
                && detect_archive_format(p).is_none()
                && !has_valid_dedup_counterpart()
            {
                return true;
            }
            continue;
        };
        let fmt = detect_archive_format(p);
        if lower.ends_with(".rar") && fmt.is_none() {
            if has_valid_dedup_counterpart() {
                continue;
            }
            return true;
        }
        if vol.scheme != RarVolumeScheme::Legacy {
            continue;
        }
        if matches!(fmt, Some(ArchiveFormat::Rar4 | ArchiveFormat::Rar5)) {
            legacy_rar_stems.insert(vol.stem.to_string());
        } else if fmt.is_none()
            && vol.order > 0
            && !is_par2_file_path(p)
            && !has_valid_dedup_counterpart()
        {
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
        // An orphan continuation selected to report a missing first volume
        // must not block recovery from a sibling .rev set.
        .filter(|p| nzbrush_core::archive::is_first_rar_volume(p))
        .filter(|p| {
            matches!(
                detect_archive_format(p),
                Some(ArchiveFormat::Rar4 | ArchiveFormat::Rar5)
            )
        })
        .flat_map(|p| extract_rar_entrypoint_stems(p))
        .collect();

    files
        .iter()
        .filter_map(|p| extract_rev_base_stem(p))
        .any(|stem| !ep_stems.contains(&stem))
}

/// Find archive entrypoints (skipping non-first RAR and split 7z volumes so each
/// multi-volume set is unpacked once with consistent rules for outer and recursive unpack).
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn find_archive_entrypoints(files: &[PathBuf]) -> Vec<PathBuf> {
    find_archive_entrypoints_with_passwords(files, &[])
}

/// Password-aware archive entrypoint discovery: decrypts `-hp` encrypted headers of obfuscated
/// RAR4/RAR5 volumes using `passwords` so multi-volume sets yield only their true first volume
/// (or a single representative entrypoint when locked so unpack reports `WrongPassword`).
pub(super) fn find_archive_entrypoints_with_passwords(
    files: &[PathBuf],
    passwords: &[PasswordCandidate],
) -> Vec<PathBuf> {
    let mut detected: Vec<(&PathBuf, ArchiveFormat)> = Vec::with_capacity(files.len());
    let mut rar_all = Vec::new();
    let mut sevenz_all = Vec::new();
    for f in files {
        let Some(fmt) = detect_archive_format(f) else {
            continue;
        };
        match fmt {
            ArchiveFormat::Rar4 | ArchiveFormat::Rar5 => rar_all.push(f.clone()),
            // Reader and application packages use ZIP as their container but
            // must be published intact, including inside an outer archive.
            ArchiveFormat::Zip
                if f.extension().and_then(|s| s.to_str()).is_some_and(|ext| {
                    ["cbz", "epub", "jar"]
                        .iter()
                        .any(|known| ext.eq_ignore_ascii_case(known))
                }) =>
            {
                continue
            }
            ArchiveFormat::SevenZ => sevenz_all.push(f.clone()),
            _ => {}
        }
        detected.push((f, fmt));
    }
    let rar_selected: HashSet<PathBuf> =
        select_rar_entrypoints_with_passwords(&rar_all, passwords, None)
            .unwrap_or_default()
            .into_iter()
            .collect();
    let sevenz_selected: HashSet<PathBuf> =
        select_7z_entrypoints(&sevenz_all).into_iter().collect();

    let mut out = Vec::new();
    let mut seen_rar: HashSet<PathBuf> = HashSet::new();
    let mut seen_sevenz: HashSet<PathBuf> = HashSet::new();
    let mut seen_zip = HashSet::new();
    for (f, fmt) in detected {
        match fmt {
            ArchiveFormat::Rar4 | ArchiveFormat::Rar5 => {
                if rar_selected.contains(f) && seen_rar.insert(f.clone()) {
                    out.push(f.clone());
                }
            }
            ArchiveFormat::SevenZ => {
                if sevenz_selected.contains(f) && seen_sevenz.insert(f.clone()) {
                    out.push(f.clone());
                }
            }
            ArchiveFormat::Zip => {
                if let Some((base, _)) = nzbrush_core::archive::parse_zip_volume_path(f) {
                    // Extraction sorts numerically, even when the NZB lists a later part first.
                    if !seen_zip.insert((f.parent(), base.to_ascii_lowercase())) {
                        continue;
                    }
                }
                out.push(f.clone());
            }
            _ => out.push(f.clone()),
        }
    }
    out
}

#[cfg(test)]
mod duplicate_rar_ops_tests {
    use super::*;
    use nzbrush_core::archive::create_rar5_volumes;

    #[test]
    fn needs_pre_unpack_rar_recovery_skips_damaged_redundant_or_rescued_duplicates() {
        let dir = tempfile::tempdir().unwrap();
        let payload: Vec<u8> = (0..8192usize)
            .map(|i| (i.wrapping_mul(31) & 0xFF) as u8)
            .collect();
        let names: Vec<String> = (1..=4).map(|i| format!("nr.part{i}.rar")).collect();
        let vols = create_rar5_volumes(
            &[("payload.bin", &payload)],
            dir.path(),
            &names,
            false,
            None,
        )
        .unwrap();

        // r5 / d2b: intact `nr.part1..4.rar` + damaged zeroed-seg0 `nr.part2.1.rar` must NOT
        // trigger pre-unpack RAR recovery.
        let dup_p2 = dir.path().join("nr.part2.1.rar");
        let mut p2_bytes = std::fs::read(&vols[1]).unwrap();
        p2_bytes[..128].fill(0);
        std::fs::write(&dup_p2, &p2_bytes).unwrap();
        let mut files_r5 = vols.clone();
        files_r5.push(dup_p2.clone());
        let eps_r5 = find_archive_entrypoints(&files_r5);
        assert_eq!(eps_r5, vec![vols[0].clone()]);
        assert!(!needs_pre_unpack_rar_recovery(&files_r5, &eps_r5));

        // d2: damaged zeroed-seg0 `nr.part2.rar` rescued by intact `nr.part2.1.rar` must NOT
        // burn pre-unpack recovery either.
        std::fs::copy(&vols[1], &dup_p2).unwrap();
        std::fs::write(&vols[1], &p2_bytes).unwrap();
        let eps_d2 = find_archive_entrypoints(&files_r5);
        assert_eq!(eps_d2, vec![vols[0].clone()]);
        assert!(!needs_pre_unpack_rar_recovery(&files_r5, &eps_d2));

        // Truly damaged primary with NO duplicate counterpart STILL triggers pre-unpack recovery.
        std::fs::remove_file(&dup_p2).unwrap();
        assert!(needs_pre_unpack_rar_recovery(&vols, &eps_d2));
    }
}
