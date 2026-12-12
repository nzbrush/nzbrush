use super::fs_ops::{
    collect_damaged_par2_paths, is_par2_file_path, list_non_meta_files, path_matches_path_set,
    sanitize_error_paths_for_config,
};
use super::{
    format_capped_list, log_par2_set_verification, log_quick_check_ext_ignore_not_applied,
    map_par2_index_files,
};
use crate::scripts::PostProcScriptContext;
use nzbrush_core::archive::{
    detect_archive_format, extract_archive_set_with_options, parse_7z_volume_name,
    parse_rar_volume_name, parse_zip_volume_path, select_rar_entrypoints_with_passwords,
    strip_dedup_numeric_suffix, ArchiveFormat, ExtractOptions, ExtractOutcome, ExtractReport,
    PasswordCandidate, RarVolumeScheme,
};
use nzbrush_core::config::{Config, PostProcessLevel};
use nzbrush_core::error::{NzbError, Result};
use nzbrush_core::par2::{
    apply_quick_check_ext_ignore, load_par2_files, par2_report_owned_paths,
    repair_par2_set_cancellable, safe_par2_target_path,
    verify_par2_set_phase1_with_threads_cancellable,
    verify_par2_set_phase2_with_streaming_cancellable,
    verify_par2_set_with_exclusions_and_threads_cancellable,
    verify_par2_set_with_threads_cancellable, NestedPar2Cache, Par2RepairReport, Par2Set,
    Par2VerifyReport,
};
use nzbrush_core::rar_recovery::{attempt_rar_recovery, is_rar_rev_file, RarRecoveryReport};
use nzbrush_core::sorting::collect_files_recursive;
use nzbrush_core::state::{JobRecord, JobStatus, StageLogEntry, StateStore};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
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
    nested_par2_cache: &Arc<Mutex<NestedPar2Cache>>,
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
                let cache_v = Arc::clone(nested_par2_cache);
                let verify_start = Instant::now();
                let span = tracing::Span::current();
                let (set, vrep) = tokio::task::spawn_blocking(move || {
                    let _enter = span.enter();
                    let verifier = cache_v
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .checkout_verifier_for_set(&dir_v, &set);
                    let vrep = verify_par2_set_phase1_with_threads_cancellable(
                        &set,
                        &dir_v,
                        Some(&verifier),
                        full_md5,
                        par2_verify_threads,
                        Some(&cancel_v),
                    )?;
                    cache_v
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .checkin_verifier_after_verify(&dir_v, &set, verifier, &vrep);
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
                let cache_v = Arc::clone(nested_par2_cache);
                let verify_start = Instant::now();
                let span = tracing::Span::current();
                let (set, vrep) = tokio::task::spawn_blocking(move || {
                    let _enter = span.enter();
                    let verifier = cache_v
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .checkout_verifier_for_set(&dir_v, &set);
                    let vrep = verify_par2_set_with_threads_cancellable(
                        &set,
                        &dir_v,
                        Some(&verifier),
                        full_md5,
                        par2_verify_threads,
                        Some(&cancel_v),
                    )?;
                    cache_v
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .checkin_verifier_after_verify(&dir_v, &set, verifier, &vrep);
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
                let cache_v = Arc::clone(nested_par2_cache);
                let phase2_start = Instant::now();
                let span = tracing::Span::current();
                let (s2, v2) = tokio::task::spawn_blocking(move || {
                    let _enter = span.enter();
                    let verifier = cache_v
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .checkout_verifier_for_set(&dir_v, &set);
                    verify_par2_set_phase2_with_streaming_cancellable(
                        &set,
                        &dir_v,
                        &mut vrep,
                        Some(&verifier),
                        &exclude_extra,
                        Some(&cancel_v),
                    )?;
                    cache_v
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .checkin_verifier_after_verify(&dir_v, &set, verifier, &vrep);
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
                            let cache_v2 = Arc::clone(nested_par2_cache);
                            let reverify_start = Instant::now();
                            let span = tracing::Span::current();
                            let (re_set, re_vrep) = tokio::task::spawn_blocking(move || {
                                let _enter = span.enter();
                                let verifier = cache_v2
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .checkout_verifier_for_set(&dir_v2, &set);
                                let rv = verify_par2_set_with_exclusions_and_threads_cancellable(
                                    &set,
                                    &dir_v2,
                                    Some(&verifier),
                                    full_md5,
                                    &exclude_extra,
                                    par2_verify_threads,
                                    Some(&cancel_v2),
                                )?;
                                cache_v2
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .checkin_verifier_after_verify(&dir_v2, &set, verifier, &rv);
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
                        let _ = store.update_job_progress(job);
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
                    let (repaired_set, repaired_vrep, rrep) =
                        tokio::task::spawn_blocking(move || {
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
                            Ok::<_, NzbError>((set, vrep, rrep))
                        })
                        .await
                        .map_err(|je| {
                            NzbError::Par2(format!("Nested PAR2 repair worker panicked: {je}"))
                        })??;
                    let repair_elapsed_ms = repair_start.elapsed().as_millis() as u64;
                    if job.status != JobStatus::Unpacking {
                        job.status = JobStatus::Unpacking;
                        let _ = store.update_job_progress(job);
                    }
                    set = repaired_set;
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
                    {
                        let mut cache_guard =
                            nested_par2_cache.lock().unwrap_or_else(|e| e.into_inner());
                        let mut zero_copy_dsts: HashSet<PathBuf> =
                            HashSet::with_capacity(rrep.zero_copy_renames.len());
                        for (src, dst) in &rrep.zero_copy_renames {
                            cache_guard.notify_zero_copy_rename(src, dst);
                            zero_copy_dsts.insert(dst.clone());
                            mutations.removed_paths.push(src.clone());
                            mutations.added_paths.push(dst.clone());
                        }
                        for extra in &rrep.removed_extra_sources {
                            cache_guard.invalidate_path(extra);
                            mutations.removed_paths.push(extra.clone());
                        }
                        for fname in &rrep.repaired_files {
                            if let Ok(target) = safe_par2_target_path(&dir, fname) {
                                if !zero_copy_dsts.contains(&target) {
                                    cache_guard.notify_repaired_file(
                                        &dir,
                                        &set,
                                        fname,
                                        rrep.verified_after_repair,
                                    );
                                }
                                mutations.added_paths.push(target);
                            }
                        }
                    }
                    par2_repair_reports.push(rrep);
                }
            }

            par2_verify_reports.push(vrep);
        }

        // Remove verified/repaired nested `.par2` metadata files so they do not clutter published output.
        if all_dir_sets_ok && job.pp_level.as_i32() >= PostProcessLevel::Unpack.as_i32() {
            let mut cache_guard = nested_par2_cache.lock().unwrap_or_else(|e| e.into_inner());
            for p in &par2_paths {
                if std::fs::remove_file(p).is_ok() {
                    cache_guard.invalidate_path(p);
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
    needs_pre_unpack_rar_recovery_excluding(files, entrypoints, &HashSet::new())
}

pub(super) fn needs_pre_unpack_rar_recovery_excluding(
    files: &[PathBuf],
    entrypoints: &[PathBuf],
    already_extracted: &HashSet<PathBuf>,
) -> bool {
    // Pre-index valid-magic RAR files (and their unsuffixed bases when dedup-suffixed) per parent
    // directory so a damaged redundant duplicate (`nr.part2.1.rar` when `nr.part2.rar` is intact)
    // or a damaged primary rescued by an intact duplicate (`nr.part2.rar` when `nr.part2.1.rar`
    // has valid magic) does not falsely burn the one-shot pre-unpack RAR recovery attempt.
    let mut valid_rar_by_dir_lower: HashSet<(PathBuf, String)> = HashSet::new();
    let mut valid_rar_stripped_bases: HashSet<(PathBuf, String)> = HashSet::new();
    for p in files {
        let lower = p
            .file_name()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        let is_extracted_rar = !already_extracted.is_empty()
            && path_matches_path_set(already_extracted, p)
            && (parse_rar_volume_name(&lower).is_some()
                || strip_dedup_numeric_suffix(&lower)
                    .is_some_and(|(b, _)| parse_rar_volume_name(&b).is_some()));
        let fmt = detect_archive_format(p);
        if is_extracted_rar || matches!(fmt, Some(ArchiveFormat::Rar4 | ArchiveFormat::Rar5)) {
            let parent = p.parent().unwrap_or_else(|| Path::new("")).to_path_buf();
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
        let in_extracted =
            !already_extracted.is_empty() && path_matches_path_set(already_extracted, p);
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
            if !in_extracted
                && lower.ends_with(".rar")
                && detect_archive_format(p).is_none()
                && !has_valid_dedup_counterpart()
            {
                return true;
            }
            continue;
        };
        if in_extracted {
            if vol.scheme == RarVolumeScheme::Legacy {
                legacy_rar_stems.insert(vol.stem.to_string());
            }
            continue;
        }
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
    let mut ep_stems: HashSet<String> = entrypoints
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
    if !already_extracted.is_empty() {
        for p in files {
            if path_matches_path_set(already_extracted, p)
                && nzbrush_core::archive::is_first_rar_volume(p)
            {
                ep_stems.extend(extract_rar_entrypoint_stems(p));
            }
        }
    }

    files
        .iter()
        .filter(|p| already_extracted.is_empty() || !path_matches_path_set(already_extracted, p))
        .filter_map(|p| extract_rev_base_stem(p))
        .any(|stem| !ep_stems.contains(&stem))
}

const ZIP_PRESERVED_PACKAGE_EXTS: &[&str] = &[
    "cbz", "epub", "jar", "war", "ear", "apk", "ipa", "aab", "whl", "egg", "xpi", "crx", "vsix",
    "nupkg", "docx", "docm", "dotx", "xlsx", "xlsm", "xltx", "pptx", "pptm", "potx", "odt", "ods",
    "odp", "odg", "ott", "ots", "otp",
];

fn preserved_package_exts_for_format(fmt: ArchiveFormat) -> &'static [&'static str] {
    match fmt {
        ArchiveFormat::Rar4 | ArchiveFormat::Rar5 => &["cbr"],
        ArchiveFormat::SevenZ => &["cb7"],
        ArchiveFormat::Tar | ArchiveFormat::TarGz | ArchiveFormat::TarBz2 => &["cbt"],
        ArchiveFormat::Zip => ZIP_PRESERVED_PACKAGE_EXTS,
    }
}

pub(super) fn is_preserved_package_extension(ext: &str, fmt: ArchiveFormat) -> bool {
    preserved_package_exts_for_format(fmt)
        .iter()
        .any(|known| ext.eq_ignore_ascii_case(known))
}

/// Inspect the first local ZIP entry (`PK\x03\x04` at byte 0) for an uncompressed `mimetype`
/// header identifying an EPUB (`application/epub+zip`) or OpenDocument package
/// (`application/vnd.oasis.opendocument*`).
pub(super) fn sniff_zip_mimetype_package_ext(path: &Path) -> Option<&'static str> {
    use std::io::Read;

    let mut f = std::fs::File::open(path).ok()?;
    let mut buf = [0u8; 512];
    let n = f.read(&mut buf).ok()?;
    if n < 38 || &buf[..4] != b"PK\x03\x04" {
        return None;
    }
    let method = u16::from_le_bytes([buf[8], buf[9]]);
    if method != 0 {
        return None;
    }
    let comp_size = u32::from_le_bytes([buf[18], buf[19], buf[20], buf[21]]) as usize;
    let name_len = u16::from_le_bytes([buf[26], buf[27]]) as usize;
    let extra_len = u16::from_le_bytes([buf[28], buf[29]]) as usize;
    let name_end = 30usize.checked_add(name_len)?;
    if name_end > n || &buf[30..name_end] != b"mimetype" {
        return None;
    }
    let data_start = name_end.checked_add(extra_len)?;
    if data_start >= n {
        return None;
    }
    let data_end = data_start.saturating_add(comp_size).min(n);
    let mime = std::str::from_utf8(&buf[data_start..data_end]).ok()?.trim();
    if mime.starts_with("application/epub+zip") {
        Some("epub")
    } else if mime.starts_with("application/vnd.oasis.opendocument.text-template") {
        Some("ott")
    } else if mime.starts_with("application/vnd.oasis.opendocument.text") {
        Some("odt")
    } else if mime.starts_with("application/vnd.oasis.opendocument.spreadsheet-template") {
        Some("ots")
    } else if mime.starts_with("application/vnd.oasis.opendocument.spreadsheet") {
        Some("ods")
    } else if mime.starts_with("application/vnd.oasis.opendocument.presentation-template") {
        Some("otp")
    } else if mime.starts_with("application/vnd.oasis.opendocument.presentation") {
        Some("odp")
    } else if mime.starts_with("application/vnd.oasis.opendocument.graphics") {
        Some("odg")
    } else if mime.starts_with("application/vnd.oasis.opendocument") {
        Some("odt")
    } else {
        None
    }
}

fn parse_positive_dedup_u32(s: &str) -> Option<u32> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes[0] == b'0' || !bytes.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u32>().ok().filter(|&n| n >= 1)
}

/// Parse a byte-split ZIP volume path, recognizing both primary `<stem>.zip.<digits>`
/// (`archive.zip.001` -> `("archive.zip", 1, None)`) and numeric-dedup siblings
/// `<stem>.zip.<N>.<digits>` / `<stem>.zip.<digits>.<N>`
/// (`archive.zip.1.001` -> `("archive.zip", 1, Some(1))`).
pub(super) fn parse_split_zip_volume_with_dedup(path: &Path) -> Option<(String, u32, Option<u32>)> {
    let leaf = path.file_name()?.to_str()?;
    let (before_last, last) = leaf.rsplit_once('.')?;
    // 1. `<stem>.zip.<N>.<digits>`
    if last.len() >= 2 && last.bytes().all(|b| b.is_ascii_digit()) {
        if let Some(vol_num) = last.parse::<u32>().ok().filter(|&n| n >= 1) {
            if let Some((before_dedup, dedup_tok)) = before_last.rsplit_once('.') {
                if let Some(dedup_num) = parse_positive_dedup_u32(dedup_tok) {
                    if let Some((stem, ext)) = before_dedup.rsplit_once('.') {
                        if !stem.is_empty() && ext.eq_ignore_ascii_case("zip") {
                            return Some((before_dedup.to_string(), vol_num, Some(dedup_num)));
                        }
                    }
                }
            }
        }
    }
    // 2. `<stem>.zip.<digits>.<N>`
    if let Some(dedup_num) = parse_positive_dedup_u32(last) {
        if let Some((before_vol, digits)) = before_last.rsplit_once('.') {
            if digits.len() >= 2 && digits.bytes().all(|b| b.is_ascii_digit()) {
                if let Some(vol_num) = digits.parse::<u32>().ok().filter(|&n| n >= 1) {
                    if let Some((stem, ext)) = before_vol.rsplit_once('.') {
                        if !stem.is_empty() && ext.eq_ignore_ascii_case("zip") {
                            return Some((before_vol.to_string(), vol_num, Some(dedup_num)));
                        }
                    }
                }
            }
        }
    }
    // 3. Non-dedup primary `<stem>.zip.<digits>`
    let (base, num) = parse_zip_volume_path(path)?;
    Some((base.to_string(), num, None))
}

/// Parse a split 7z volume path, recognizing both primary `<stem>.7z.<digits>`
/// (`archive.7z.001` -> `("archive.7z", 1, None)`) and numeric-dedup siblings
/// `<stem>.7z.<N>.<digits>` / `<stem>.7z.<digits>.<N>`
/// (`archive.7z.1.001` -> `("archive.7z", 1, Some(1))`).
pub(super) fn parse_split_7z_volume_with_dedup(path: &Path) -> Option<(String, u32, Option<u32>)> {
    let leaf = path.file_name()?.to_str()?;
    let (before_last, last) = leaf.rsplit_once('.')?;
    // 1. `<stem>.7z.<N>.<digits>`
    if !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit()) {
        if let Some(vol_num) = last.parse::<u32>().ok().filter(|&n| n >= 1) {
            if let Some((before_dedup, dedup_tok)) = before_last.rsplit_once('.') {
                if let Some(dedup_num) = parse_positive_dedup_u32(dedup_tok) {
                    if let Some((stem, ext)) = before_dedup.rsplit_once('.') {
                        if !stem.is_empty() && ext.eq_ignore_ascii_case("7z") {
                            return Some((before_dedup.to_string(), vol_num, Some(dedup_num)));
                        }
                    }
                }
            }
        }
    }
    // 2. `<stem>.7z.<digits>.<N>`
    if let Some(dedup_num) = parse_positive_dedup_u32(last) {
        if let Some((before_vol, digits)) = before_last.rsplit_once('.') {
            if digits.len() >= 2 && digits.bytes().all(|b| b.is_ascii_digit()) {
                if let Some(vol_num) = digits.parse::<u32>().ok().filter(|&n| n >= 1) {
                    if let Some((stem, ext)) = before_vol.rsplit_once('.') {
                        if !stem.is_empty() && ext.eq_ignore_ascii_case("7z") {
                            return Some((before_vol.to_string(), vol_num, Some(dedup_num)));
                        }
                    }
                }
            }
        }
    }
    // 3. Non-dedup primary `<stem>.7z.<digits>`
    let parsed = parse_7z_volume_name(leaf)?;
    Some((format!("{}.7z", parsed.stem), parsed.volume_number, None))
}

/// Returns `true` if `path` carries an explicit standard archive or split-volume filename
/// extension (`.zip`, `.rar`, `.7z`, `.tar`, `.gz`, `.tgz`, `.bz2`, `.tbz2`, `.xz`, `.txz`,
/// `.r00`..`.z99`, `.001`..`.999`, or split `.zip`/`.7z`/RAR volume patterns).
pub(super) fn has_explicit_archive_or_volume_ext(path: &Path) -> bool {
    if parse_split_zip_volume_with_dedup(path).is_some()
        || parse_split_7z_volume_with_dedup(path).is_some()
    {
        return true;
    }
    let Some(leaf) = path.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    let lower = leaf.to_ascii_lowercase();
    let check_one = |name: &str| -> bool {
        if parse_rar_volume_name(name).is_some() || parse_7z_volume_name(name).is_some() {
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
        let b = ext.as_bytes();
        if b.len() == 3
            && (b'r'..=b'z').contains(&b[0])
            && b[1].is_ascii_digit()
            && b[2].is_ascii_digit()
        {
            return true;
        }
        b.len() == 3
            && b.iter().all(|d| d.is_ascii_digit())
            && ext.parse::<u32>().is_ok_and(|n| n >= 1)
    };
    check_one(&lower)
        || strip_dedup_numeric_suffix(&lower).is_some_and(|(base, _)| check_one(&base))
}

fn clean_job_title_for_ext_check(job_name: &str) -> &str {
    let mut s = job_name.trim();
    if let Some(open) = s.rfind("{{") {
        if s.ends_with("}}") && open > 0 {
            s = s[..open].trim();
        }
    }
    s
}

pub(super) fn job_name_preserved_package_ext(
    job_name: &str,
    fmt: ArchiveFormat,
) -> Option<&'static str> {
    let cleaned = clean_job_title_for_ext_check(job_name);
    let ext = Path::new(cleaned).extension()?.to_str()?;
    preserved_package_exts_for_format(fmt)
        .iter()
        .copied()
        .find(|known| ext.eq_ignore_ascii_case(known))
}

/// Infer the deliverable package extension (`.epub`, `.cbz`, `.cbr`, `.cb7`, `.cbt`, `.docx`,
/// `.apk`, `.odt`, ...) for an obfuscated or extensionless package file skipped during unpack.
pub(super) fn infer_preserved_package_extension(
    path: &Path,
    job_name: Option<&str>,
) -> Option<&'static str> {
    let fmt = detect_archive_format(path)?;
    if let Some(ext) = path.extension().and_then(|s| s.to_str()) {
        if let Some(found) = preserved_package_exts_for_format(fmt)
            .iter()
            .copied()
            .find(|known| ext.eq_ignore_ascii_case(known))
        {
            return Some(found);
        }
    }
    if fmt == ArchiveFormat::Zip {
        if let Some(mime_ext) = sniff_zip_mimetype_package_ext(path) {
            return Some(mime_ext);
        }
    }
    job_name.and_then(|jn| job_name_preserved_package_ext(jn, fmt))
}

/// Find archive entrypoints (skipping non-first RAR and split 7z volumes so each
/// multi-volume set is unpacked once with consistent rules for outer and recursive unpack).
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn find_archive_entrypoints(files: &[PathBuf]) -> Vec<PathBuf> {
    find_archive_entrypoints_for_job(files, &[], None)
}

pub(super) fn find_archive_entrypoints_with_passwords(
    files: &[PathBuf],
    passwords: &[PasswordCandidate],
) -> Vec<PathBuf> {
    find_archive_entrypoints_for_job(files, passwords, None)
}

/// Password- and job-title-aware archive entrypoint discovery:
/// - Preserves deliverable package formats (`.cbz`, `.epub`, `.jar`, `.apk`, `.docx`, `.odt`,
///   `.cbr`, `.cb7`, `.cbt`, etc.), extensionless EPUB/ODF ZIPs (`mimetype`), and single
///   obfuscated/extensionless package payloads whose `job_name` ends with a matching preserved
///   package extension.
/// - Decrypts `-hp` encrypted headers of obfuscated RAR4/RAR5 volumes using `passwords`.
/// - Groups split `.zip.NNN` / `.zip.N.NNN` and split `.7z.NNN` / `.7z.N.NNN` volumes by their
///   canonical archive base name, preferring the non-dedup primary `.001` when present and never
///   emitting dedup `.1.001` siblings as standalone broken archive entrypoints.
pub(super) fn find_archive_entrypoints_for_job(
    files: &[PathBuf],
    passwords: &[PasswordCandidate],
    job_name: Option<&str>,
) -> Vec<PathBuf> {
    let mut detected: Vec<(&PathBuf, ArchiveFormat)> = Vec::with_capacity(files.len());
    for f in files {
        let fmt = if parse_split_7z_volume_with_dedup(f).is_some_and(|(_, vol, _)| vol >= 2) {
            Some(ArchiveFormat::SevenZ)
        } else if parse_split_zip_volume_with_dedup(f).is_some_and(|(_, vol, _)| vol >= 2) {
            Some(ArchiveFormat::Zip)
        } else {
            detect_archive_format(f)
        };
        let Some(fmt) = fmt else {
            continue;
        };
        if f.extension()
            .and_then(|s| s.to_str())
            .is_some_and(|ext| is_preserved_package_extension(ext, fmt))
        {
            continue;
        }
        if fmt == ArchiveFormat::Zip
            && !has_explicit_archive_or_volume_ext(f)
            && sniff_zip_mimetype_package_ext(f).is_some()
        {
            continue;
        }
        detected.push((f, fmt));
    }

    if detected.len() == 1 {
        let (f, fmt) = detected[0];
        if !has_explicit_archive_or_volume_ext(f)
            && job_name.is_some_and(|jn| job_name_preserved_package_ext(jn, fmt).is_some())
        {
            return Vec::new();
        }
    }

    type SplitVolumeRankMap = HashMap<(PathBuf, String), ((bool, u32, u32), PathBuf)>;

    let mut rar_all = Vec::new();
    let mut sevenz_split_best: SplitVolumeRankMap = HashMap::new();
    let mut zip_split_best: SplitVolumeRankMap = HashMap::new();

    for &(f, fmt) in &detected {
        match fmt {
            ArchiveFormat::Rar4 | ArchiveFormat::Rar5 => rar_all.push(f.clone()),
            ArchiveFormat::SevenZ => {
                if let Some((base, vol, dedup)) = parse_split_7z_volume_with_dedup(f) {
                    let parent = f.parent().unwrap_or_else(|| Path::new("")).to_path_buf();
                    let key = (parent, base.to_ascii_lowercase());
                    let rank = (dedup.is_some(), vol, dedup.unwrap_or(0));
                    match sevenz_split_best.get(&key) {
                        Some((prev_rank, prev_path))
                            if (*prev_rank, prev_path.as_path()) <= (rank, f.as_path()) => {}
                        _ => {
                            sevenz_split_best.insert(key, (rank, f.clone()));
                        }
                    }
                }
            }
            ArchiveFormat::Zip => {
                if let Some((base, vol, dedup)) = parse_split_zip_volume_with_dedup(f) {
                    let parent = f.parent().unwrap_or_else(|| Path::new("")).to_path_buf();
                    let key = (parent, base.to_ascii_lowercase());
                    let rank = (dedup.is_some(), vol, dedup.unwrap_or(0));
                    match zip_split_best.get(&key) {
                        Some((prev_rank, prev_path))
                            if (*prev_rank, prev_path.as_path()) <= (rank, f.as_path()) => {}
                        _ => {
                            zip_split_best.insert(key, (rank, f.clone()));
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let rar_selected: HashSet<PathBuf> =
        select_rar_entrypoints_with_passwords(&rar_all, passwords, None)
            .unwrap_or_default()
            .into_iter()
            .collect();

    let mut out = Vec::new();
    let mut seen_rar: HashSet<PathBuf> = HashSet::new();
    let mut seen_sevenz_singles: HashSet<PathBuf> = HashSet::new();
    let mut seen_sevenz_groups: HashSet<(PathBuf, String)> = HashSet::new();
    let mut seen_zip_groups: HashSet<(PathBuf, String)> = HashSet::new();

    for (f, fmt) in detected {
        match fmt {
            ArchiveFormat::Rar4 | ArchiveFormat::Rar5 => {
                if rar_selected.contains(f) && seen_rar.insert(f.clone()) {
                    out.push(f.clone());
                }
            }
            ArchiveFormat::SevenZ => {
                if let Some((base, _, _)) = parse_split_7z_volume_with_dedup(f) {
                    let parent = f.parent().unwrap_or_else(|| Path::new("")).to_path_buf();
                    let key = (parent, base.to_ascii_lowercase());
                    if seen_sevenz_groups.insert(key.clone()) {
                        if let Some((_, best)) = sevenz_split_best.get(&key) {
                            out.push(best.clone());
                        }
                    }
                } else if seen_sevenz_singles.insert(f.clone()) {
                    out.push(f.clone());
                }
            }
            ArchiveFormat::Zip => {
                if let Some((base, _, _)) = parse_split_zip_volume_with_dedup(f) {
                    let parent = f.parent().unwrap_or_else(|| Path::new("")).to_path_buf();
                    let key = (parent, base.to_ascii_lowercase());
                    if seen_zip_groups.insert(key.clone()) {
                        if let Some((_, best)) = zip_split_best.get(&key) {
                            out.push(best.clone());
                        }
                    }
                } else {
                    out.push(f.clone());
                }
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
