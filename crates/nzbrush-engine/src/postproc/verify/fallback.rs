use super::super::archive_ops::{collect_rar_candidates, run_rar_recovery_in_dir};
use super::super::fs_ops::{
    find_sfv_files, insert_normalized_path, list_non_meta_files, path_matches_path_set,
    sanitize_error_paths_for_config, verify_sfv_files,
};
use super::super::par2_helpers::{
    append_repair_stage_actions, format_capped_list, record_rar_repaired_paths,
};
use super::super::publish::fail_postproc_with_script;
use super::super::snapshot::JobFileSnapshot;
use super::super::types::{duration_us, PostProcResult};
use crate::fault::FaultInjector;
use crate::scripts::PostProcScriptContext;
use nzbrush_core::config::Config;
use nzbrush_core::error::{NzbError, Result};
use nzbrush_core::par2::is_quick_check_ignored_file;
use nzbrush_core::rar_recovery::is_rar_rev_file;
use nzbrush_core::state::{JobRecord, JobStatus, StageLogEntry, StateStore};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Instant;

/// Step 1b: Attempt RAR Recovery Record / `.rev` repair when incomplete non-PAR2 file(s)
/// remain uncovered after PAR2 (e.g. `pp=Repair` with RAR5 `-rr` / `.rev` and no PAR2),
/// before running the SFV fallback so repaired RAR volumes pass SFV verification.
#[allow(clippy::too_many_arguments)]
pub(super) async fn run_uncovered_rar_recovery(
    cfg: &Config,
    store: &Arc<StateStore>,
    job: &mut JobRecord,
    cancel: &Arc<AtomicBool>,
    fast_lane: bool,
    file_snapshot: &mut JobFileSnapshot<'_>,
    outer_rar_recovery_attempted: &mut bool,
    had_rar_repair: &mut bool,
    verified_ok: &mut bool,
    any_par2_set_failed: bool,
    par2_covered_paths: &HashSet<PathBuf>,
    par2_broken_covered_paths: &HashSet<PathBuf>,
    broken_output_files: &HashSet<PathBuf>,
    par2_detected_paths: &HashSet<PathBuf>,
    claimed_protected_paths: &HashSet<PathBuf>,
    rar_repaired_paths: &mut HashSet<PathBuf>,
    stages: &mut Vec<StageLogEntry>,
    par2_repair_us: &mut u64,
    pp_db_commit_us: &mut u64,
) -> Result<Option<PostProcResult>> {
    if *outer_rar_recovery_attempted {
        return Ok(None);
    }

    let job_files_rr = file_snapshot.files()?;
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
    let seg_summaries_rr = file_snapshot.segment_summaries()?;
    let mut has_uncovered_incomplete = false;
    for f in job_files_rr.iter() {
        if f.deleted || f.is_par2 || f.is_par2_recovery {
            continue;
        }
        if is_rar_rev_file(Path::new(&f.filename)) {
            continue;
        }
        let sum = seg_summaries_rr
            .get(&f.file_index)
            .copied()
            .unwrap_or_default();
        if sum.incomplete_segment_count() == 0 && !sum.has_incomplete_assembly(f.completed) {
            continue;
        }
        let fpath = job.work_dir.join(&f.filename);
        if path_matches_path_set(par2_covered_paths, &fpath)
            || path_matches_path_set(par2_broken_covered_paths, &fpath)
            || path_matches_path_set(broken_output_files, &fpath)
            || path_matches_path_set(rar_repaired_paths, &fpath)
        {
            continue;
        }
        if is_quick_check_ignored_file(&f.filename, &cfg.quick_check_ext_ignore)
            && non_par2_data_count_rr > 0
        {
            continue;
        }
        if fpath.is_file()
            && path_matches_path_set(par2_detected_paths, &fpath)
            && !path_matches_path_set(claimed_protected_paths, &fpath)
        {
            continue;
        }
        has_uncovered_incomplete = true;
        break;
    }

    if !has_uncovered_incomplete {
        return Ok(None);
    }

    let work_files_rr = list_non_meta_files(&job.work_dir)?;
    let rar_cands = collect_rar_candidates(&work_files_rr);
    let has_rev = work_files_rr.iter().any(|p| is_rar_rev_file(p));
    if !has_rev && rar_cands.is_empty() {
        return Ok(None);
    }

    if fast_lane {
        return Ok(Some(PostProcResult::DeferToStandardLane {
            reason: "rar_recovery_needed".into(),
            updated_direct_unpack_report: None,
        }));
    }

    *outer_rar_recovery_attempted = true;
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
        let t_db = Instant::now();
        let _ = store.update_job_progress(job);
        *pp_db_commit_us = pp_db_commit_us.saturating_add(duration_us(t_db.elapsed()));
    }
    let rar_rec_start = Instant::now();
    let rrep = run_rar_recovery_in_dir(&job.work_dir, rar_cands, cancel).await?;
    *par2_repair_us = par2_repair_us.saturating_add(duration_us(rar_rec_start.elapsed()));
    if rrep.did_repair() {
        file_snapshot.invalidate();
        *had_rar_repair = true;
        if !any_par2_set_failed {
            *verified_ok = true;
        }
        record_rar_repaired_paths(&job.work_dir, &rrep, rar_repaired_paths);
        let sanitized: Vec<String> = rrep
            .actions
            .iter()
            .map(|a| sanitize_error_paths_for_config(a, cfg))
            .collect();
        append_repair_stage_actions(stages, sanitized);
    }

    Ok(None)
}

/// Step 1c: SFV fallback when no PAR2 files are present (runs after Step 1b RAR `.rev`/RR
/// repair so repaired RAR volumes pass SFV verification).
#[allow(clippy::too_many_arguments)]
pub(super) async fn run_sfv_fallback(
    cfg: &Config,
    job: &mut JobRecord,
    primary_group: &str,
    script_ctx: &PostProcScriptContext,
    faults: &FaultInjector,
    file_snapshot: &mut JobFileSnapshot<'_>,
    rar_repaired_paths: &HashSet<PathBuf>,
    sfv_verified_siblings: &mut HashMap<String, PathBuf>,
    verified_ok: &mut bool,
    stages: &mut Vec<StageLogEntry>,
) -> Result<Option<PostProcResult>> {
    if !cfg.sfv_check {
        return Ok(None);
    }

    let sfv_files = find_sfv_files(&job.work_dir)?;
    if sfv_files.is_empty() {
        return Ok(None);
    }

    let sfv_job_files = file_snapshot.files()?;
    let sfv_seg_summaries = file_snapshot.segment_summaries()?;
    let mut incomplete_job_paths: HashSet<PathBuf> = HashSet::new();
    for f in sfv_job_files.iter() {
        if f.deleted {
            continue;
        }
        let fpath = job.work_dir.join(&f.filename);
        if path_matches_path_set(rar_repaired_paths, &fpath) {
            continue;
        }
        let sum = sfv_seg_summaries
            .get(&f.file_index)
            .copied()
            .unwrap_or_default();
        if sum.incomplete_segment_count() > 0 || sum.has_incomplete_assembly(f.completed) {
            insert_normalized_path(&mut incomplete_job_paths, fpath);
        }
    }
    let (skipped_incomplete_sfv_files, complete_sfv_files): (Vec<PathBuf>, Vec<PathBuf>) =
        sfv_files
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
                && !is_quick_check_ignored_file(&f.filename, &cfg.quick_check_ext_ignore)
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
                *sfv_verified_siblings = report.verified_sibling_matches;
                if count > 0 {
                    *verified_ok = true;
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
                let reason =
                    sanitize_error_paths_for_config(&format!("SFV verification failed: {e}"), cfg);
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
                return Ok(Some(
                    fail_postproc_with_script(
                        cfg,
                        job,
                        1,
                        primary_group,
                        script_ctx,
                        faults,
                        reason,
                        std::mem::take(stages),
                    )
                    .await,
                ));
            }
        }
    } else if !sfv_actions.is_empty() {
        stages.push(StageLogEntry {
            name: "Verify".into(),
            actions: sfv_actions,
        });
    }

    Ok(None)
}
