mod fallback;
mod par2_fetch;

use super::archive_ops::try_rar_recovery_on_par2_shortfall;
use super::par2_helpers::{
    append_repair_stage_actions, apply_and_record_quick_check_ext_ignore,
    collect_colliding_par2_targets, collect_other_set_exclusions, format_capped_list,
    format_par2_repair_action, handle_unrepairable_par2_set, log_par2_set_verification,
    map_par2_index_files, maybe_disambiguate_par2_set, prune_stale_recovery_slices,
    record_claimed_protected_paths, record_par2_covered_paths, record_rar_repaired_paths,
    resolve_multi_set_owned_paths, should_skip_heuristic_set, sync_par2_renamed_job_files,
    LoadedPar2Sets, ObfuscatedPar2SetAllowance, UnrepairablePar2Decision,
};
use super::publish::fail_postproc_with_script;
use super::snapshot::JobFileSnapshot;
use super::types::{duration_us, Par2VolumeFetcher, PostProcResult};
use crate::fault::FaultInjector;
use crate::scripts::PostProcScriptContext;
use fallback::{run_sfv_fallback, run_uncovered_rar_recovery};
use nzbrush_core::config::{Config, PostProcessLevel};
use nzbrush_core::error::{NzbError, Result};
use nzbrush_core::par2::{
    repair_par2_set_cancellable, update_report_recovery_slices,
    verify_par2_set_phase1_with_threads_cancellable,
    verify_par2_set_phase2_with_streaming_cancellable,
    verify_par2_set_with_exclusions_and_threads_cancellable,
    verify_par2_set_with_threads_cancellable, Par2RepairReport, Par2Set, Par2VerifyReport,
    StreamingPar2Verifier,
};
use nzbrush_core::state::{JobRecord, JobStatus, StageLogEntry, StateStore};
use par2_fetch::{
    collect_obfuscated_par2_allowances, discover_and_bootstrap_par2_sets,
    fetch_par2_recovery_volumes, Par2BootstrapOutcome,
};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

#[derive(Default)]
pub(super) struct VerifyRepairState {
    pub(super) par2_verify_reports: Vec<Par2VerifyReport>,
    pub(super) par2_repair_reports: Vec<Par2RepairReport>,
    pub(super) verified_ok: bool,
    pub(super) outer_rar_recovery_attempted: bool,
    pub(super) had_rar_repair: bool,
    pub(super) partial_broken_reasons: Vec<String>,
    pub(super) partial_broken_pp_status: i32,
    pub(super) broken_output_files: HashSet<PathBuf>,
    pub(super) claimed_protected_paths: HashSet<PathBuf>,
    pub(super) par2_covered_paths: HashSet<PathBuf>,
    pub(super) par2_broken_covered_paths: HashSet<PathBuf>,
    pub(super) par2_detected_paths: HashSet<PathBuf>,
    pub(super) rar_repaired_paths: HashSet<PathBuf>,
    pub(super) sfv_verified_siblings: HashMap<String, PathBuf>,
    pub(super) par2_reconstructed_from_scratch_specs: Vec<(String, u64)>,
    pub(super) par2_ignored_missing_specs: Vec<(String, u64)>,
    pub(super) missing_obf_index_max_bytes: Vec<u64>,
    pub(super) obfuscated_par2_allowances: Vec<ObfuscatedPar2SetAllowance>,
    pub(super) par2_verify_us: u64,
    pub(super) par2_repair_us: u64,
    pub(super) sfv_rar_verify_us: u64,
    pub(super) completeness_us: u64,
    pub(super) pp_db_commit_us: u64,
}

pub(super) enum VerifyStageOutcome {
    Continue(Box<VerifyRepairState>),
    Finish(Box<PostProcResult>),
}

/// Step 1: Outer PAR2 verification/repair, RAR `.rev`/RR recovery for uncovered incomplete files,
/// and SFV fallback verification when no PAR2 files are present.
#[allow(clippy::too_many_arguments)]
pub(super) async fn run_verify_and_repair_stage<F: Par2VolumeFetcher>(
    cfg: &Config,
    store: &Arc<StateStore>,
    job: &mut JobRecord,
    primary_group: &str,
    streaming_par2: Option<Arc<StreamingPar2Verifier>>,
    consumed_volumes: &[PathBuf],
    fetcher: &F,
    faults: &FaultInjector,
    cancel: &Arc<AtomicBool>,
    fast_lane: bool,
    file_snapshot: &mut JobFileSnapshot<'_>,
    stages: &mut Vec<StageLogEntry>,
    script_ctx: &mut PostProcScriptContext,
) -> Result<VerifyStageOutcome> {
    // A pending handoff can predate a settings change. When quick verification
    // is off, even a fully populated download cache must not bypass disk reads.
    let streaming_par2 = streaming_par2.filter(|_| cfg.par2_streaming_verify);
    let mut state = VerifyRepairState::default();
    if job.pp_level.as_i32() < PostProcessLevel::Repair.as_i32() {
        return Ok(VerifyStageOutcome::Continue(Box::new(state)));
    }

    let mut verify_actions = Vec::new();
    let mut any_par2_set_failed = false;

    let (par2_paths, loaded) = match discover_and_bootstrap_par2_sets(
        job,
        consumed_volumes,
        fetcher,
        cancel,
        fast_lane,
        file_snapshot,
        script_ctx,
        &mut verify_actions,
        &mut state.par2_detected_paths,
        &mut state.completeness_us,
    )
    .await?
    {
        Par2BootstrapOutcome::Ready { par2_paths, loaded } => (par2_paths, loaded),
        Par2BootstrapOutcome::DeferToStandardLane { reason } => {
            return Ok(VerifyStageOutcome::Finish(Box::new(
                PostProcResult::DeferToStandardLane {
                    reason,
                    updated_direct_unpack_report: None,
                },
            )));
        }
    };

    let LoadedPar2Sets {
        mut sets,
        primary_set_ids,
        heuristic_sources_by_set,
        sources_by_set: mut par2_sources_by_set,
    } = loaded;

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
        let par2_verify_threads = cfg.par2_scan_threads();
        let mut all_sets_ok = true;
        let mut any_recovery_fetched = false;
        let mut processed_par2_set_stats: Vec<([u8; 16], usize, usize, u64)> = Vec::new();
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
                        &state.claimed_protected_paths,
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
                    let cancel_v = Arc::clone(cancel);
                    let should_prune =
                        has_heuristic_files || !state.claimed_protected_paths.is_empty();
                    let claimed_v = if should_prune {
                        state.claimed_protected_paths.clone()
                    } else {
                        HashSet::new()
                    };
                    let verify_start = Instant::now();
                    let span = tracing::Span::current();
                    let (set, vrep) = crate::postproc::priority::spawn_blocking(move || {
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
                    .map_err(|je| NzbError::Par2(format!("PAR2 verify worker panicked: {je}")))??;
                    let phase1_d = verify_start.elapsed();
                    state.par2_verify_us =
                        state.par2_verify_us.saturating_add(duration_us(phase1_d));
                    let phase1_ms = phase1_d.as_millis() as u64;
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
                        state
                            .par2_repair_reports
                            .iter()
                            .any(|r: &Par2RepairReport| {
                                r.repaired_slices > 0 || !r.all_zero_copy_renames
                            });
                    let sv_v = if prior_byte_repair {
                        None
                    } else {
                        streaming_par2.clone()
                    };
                    let cancel_v = Arc::clone(cancel);
                    let should_prune =
                        has_heuristic_files || !state.claimed_protected_paths.is_empty();
                    let exclude_v = state.claimed_protected_paths.clone();
                    let verify_start = Instant::now();
                    let span = tracing::Span::current();
                    let (set, vrep) = crate::postproc::priority::spawn_blocking(move || {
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
                    .map_err(|je| NzbError::Par2(format!("PAR2 verify worker panicked: {je}")))??;
                    let verify_d = verify_start.elapsed();
                    state.par2_verify_us =
                        state.par2_verify_us.saturating_add(duration_us(verify_d));
                    let elapsed_ms = verify_d.as_millis() as u64;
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
                        &state.claimed_protected_paths,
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
                if (has_heuristic_files || !state.claimed_protected_paths.is_empty())
                    && prune_stale_recovery_slices(&mut set, &state.claimed_protected_paths) > 0
                {
                    update_report_recovery_slices(&set, &mut vrep);
                }
                let index_file = index_file_map
                    .get(&sid)
                    .cloned()
                    .unwrap_or_else(|| format!("{}.par2", &vrep.set_id[..8]));
                if multi_set && vrep.needs_repair {
                    let exclude_extra = collect_other_set_exclusions(
                        sid,
                        Some(&state.claimed_protected_paths),
                        &owned_by_set,
                    );
                    let work_dir_v = job.work_dir.clone();
                    let prior_byte_repair =
                        state
                            .par2_repair_reports
                            .iter()
                            .any(|r: &Par2RepairReport| {
                                r.repaired_slices > 0 || !r.all_zero_copy_renames
                            });
                    let sv_v = if prior_byte_repair {
                        None
                    } else {
                        streaming_par2.clone()
                    };
                    let cancel_v = Arc::clone(cancel);
                    let phase2_start = Instant::now();
                    let span = tracing::Span::current();
                    let (s2, v2) = crate::postproc::priority::spawn_blocking(move || {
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
                    let phase2_d = phase2_start.elapsed();
                    state.par2_verify_us =
                        state.par2_verify_us.saturating_add(duration_us(phase2_d));
                    verify_elapsed_ms =
                        verify_elapsed_ms.saturating_add(phase2_d.as_millis() as u64);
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
                    &state.claimed_protected_paths,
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

                apply_and_record_quick_check_ext_ignore(
                    &job.nzo_id,
                    "outer",
                    "PAR2 set",
                    &index_file,
                    &mut vrep,
                    &cfg.quick_check_ext_ignore,
                    true,
                    &mut verify_actions,
                );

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
                    if fast_lane {
                        return Ok(VerifyStageOutcome::Finish(Box::new(
                            PostProcResult::DeferToStandardLane {
                                reason: format!(
                                    "par2_repair_needed(set={},missing_or_damaged={})",
                                    &vrep.set_id[..8],
                                    vrep.missing_or_damaged_slices
                                ),
                                updated_direct_unpack_report: None,
                            },
                        )));
                    }

                    if !multi_set
                        && !has_heuristic_files
                        && vrep.missing_or_damaged_slices > 0
                        && !cancel.load(Ordering::Acquire)
                    {
                        let start = Instant::now();
                        if let Some((idx, bytes)) =
                            fetcher.recover_original(&set, &vrep, cancel).await?
                        {
                            let f = &mut vrep.files[idx];
                            let repaired = f.damaged_slices.len();
                            f.damaged_slices.clear();
                            f.valid_slices = f.total_slices;
                            f.needs_reconstruction = false;
                            f.verified_without_reread = false;
                            state.par2_repair_reports.push(Par2RepairReport {
                                set_id: vrep.set_id.clone(),
                                repaired_slices: repaired,
                                repaired_files: vec![f.filename.clone()],
                                verified_after_repair: true,
                                ..Default::default()
                            });
                            vrep.valid_slices = vrep.valid_slices.saturating_add(repaired);
                            vrep.missing_or_damaged_slices = 0;
                            vrep.repairable = true;
                            vrep.needs_repair = false;
                            job.bytes_downloaded = job.bytes_downloaded.saturating_add(bytes);
                            script_ctx.bytes_tried = script_ctx.bytes_tried.saturating_add(bytes);
                            file_snapshot.invalidate();
                            verify_actions.push(format!("Recovered {repaired} damaged slices from original article ({bytes} bytes), file MD5 verified"));
                        }
                        state.par2_repair_us = state
                            .par2_repair_us
                            .saturating_add(duration_us(start.elapsed()));
                    }
                    let (fetched_set, fetched_vrep) = fetch_par2_recovery_volumes(
                        cfg,
                        job,
                        fetcher,
                        cancel,
                        sid,
                        &index_file,
                        set,
                        vrep,
                        has_heuristic_files,
                        full_md5,
                        par2_verify_threads,
                        &colliding_targets_lower,
                        &state.claimed_protected_paths,
                        &owned_by_set,
                        &mut any_recovery_fetched,
                        file_snapshot,
                        &mut par2_sources_by_set,
                        &mut state.par2_detected_paths,
                        script_ctx,
                        &mut verify_actions,
                        &mut state.par2_verify_us,
                        &mut state.completeness_us,
                    )
                    .await?;
                    set = fetched_set;
                    vrep = fetched_vrep;

                    if cancel.load(Ordering::Relaxed) {
                        return Err(NzbError::Cancelled);
                    }

                    // If PAR2 alone does not have enough recovery blocks, try RAR Recovery Record / `.rev`
                    // volumes when RAR candidates or `.rev` files are present, then re-verify PAR2.
                    let work_dir_rr = job.work_dir.clone();
                    let (next_set, rar_shortfall) = try_rar_recovery_on_par2_shortfall(
                        cfg,
                        Some(store),
                        job,
                        &work_dir_rr,
                        None,
                        "par2_shortfall",
                        sid,
                        set,
                        &mut vrep,
                        Some(&state.claimed_protected_paths),
                        &owned_by_set,
                        None,
                        &mut state.outer_rar_recovery_attempted,
                        &mut verify_actions,
                        cancel,
                    )
                    .await?;
                    set = next_set;
                    if let Some(out) = rar_shortfall {
                        file_snapshot.invalidate();
                        state.pp_db_commit_us = state
                            .pp_db_commit_us
                            .saturating_add(duration_us(out.db_elapsed));
                        let rar_us = duration_us(out.rar_elapsed);
                        state.par2_repair_us = state.par2_repair_us.saturating_add(rar_us);
                        state.sfv_rar_verify_us = state.sfv_rar_verify_us.saturating_add(rar_us);
                        if let Some(reverify_d) = out.reverify_elapsed {
                            state.had_rar_repair = true;
                            record_rar_repaired_paths(
                                &job.work_dir,
                                &out.rar_report,
                                &mut state.rar_repaired_paths,
                            );
                            if (has_heuristic_files || !state.claimed_protected_paths.is_empty())
                                && prune_stale_recovery_slices(
                                    &mut set,
                                    &state.claimed_protected_paths,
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
                                &state.claimed_protected_paths,
                                &owned_by_set,
                                &mut verify_actions,
                            );
                            verify_actions.push(format!(
                                "PAR2 re-verify after RAR recovery ({}): {}/{} slices valid",
                                &vrep.set_id[..8],
                                vrep.valid_slices,
                                vrep.total_slices
                            ));
                            apply_and_record_quick_check_ext_ignore(
                                &job.nzo_id,
                                "outer_after_rar_recovery",
                                "PAR2 set",
                                &index_file,
                                &mut vrep,
                                &cfg.quick_check_ext_ignore,
                                false,
                                &mut verify_actions,
                            );
                            state.par2_verify_us =
                                state.par2_verify_us.saturating_add(duration_us(reverify_d));
                            log_par2_set_verification(
                                &job.nzo_id,
                                "outer_after_rar_recovery",
                                &index_file,
                                &set,
                                &vrep,
                                &job.work_dir,
                                &cfg.quick_check_ext_ignore,
                                reverify_d.as_millis() as u64,
                            );
                        }
                    }

                    let repair = if vrep.needs_repair && vrep.repairable {
                        if job.status != JobStatus::Repairing {
                            job.status = JobStatus::Repairing;
                            crate::postproc::priority::stage(job.status);
                            let t_db = Instant::now();
                            let _ = store.update_job_progress(job);
                            state.pp_db_commit_us = state
                                .pp_db_commit_us
                                .saturating_add(duration_us(t_db.elapsed()));
                        }
                        let work_dir_rep = job.work_dir.clone();
                        let par2_inplace = cfg.par2_inplace;
                        let par2_threads = cfg.par2_threads;
                        let par2_memory_mb = cfg.par2_memory_mb;
                        let repair_hold = crate::postproc::hold_downloads(cfg.pause_on_repair);
                        let limit = std::time::Duration::from_secs(cfg.par2_time_limit_secs.into());
                        let cancel_rep = Arc::clone(cancel);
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
                            crate::postproc::priority::spawn_blocking(move || {
                                let _enter = span.enter();
                                let _repair_hold = repair_hold;
                                let rrep = crate::postproc::par2_helpers::timed_repair(
                                    limit,
                                    &cancel_rep,
                                    |stop| {
                                        repair_par2_set_cancellable(
                                            &set,
                                            &work_dir_rep,
                                            &vrep,
                                            par2_inplace,
                                            par2_threads,
                                            par2_memory_mb,
                                            Some(stop),
                                        )
                                    },
                                )?;
                                Ok::<_, NzbError>((set, vrep, rrep))
                            })
                            .await
                            .map_err(|je| {
                                NzbError::Par2(format!("PAR2 repair worker panicked: {je}"))
                            })??;
                        let repair_d = repair_start.elapsed();
                        state.par2_repair_us =
                            state.par2_repair_us.saturating_add(duration_us(repair_d));
                        let repair_elapsed_ms = repair_d.as_millis() as u64;
                        set = repaired_set;
                        vrep = repaired_vrep;
                        rrep.map(|report| (report, repair_elapsed_ms))
                    } else {
                        None
                    };
                    if vrep.needs_repair && repair.is_none() {
                        match handle_unrepairable_par2_set(
                            cfg,
                            store,
                            &job.nzo_id,
                            "outer",
                            None,
                            &job.work_dir,
                            &index_file,
                            &vrep,
                            true,
                            vrep.repairable,
                            "PAR2",
                            &mut verify_actions,
                            stages,
                            &mut state.partial_broken_reasons,
                            &mut state.partial_broken_pp_status,
                            &mut state.broken_output_files,
                        ) {
                            UnrepairablePar2Decision::ContinueKeepBroken => {
                                record_claimed_protected_paths(
                                    &job.work_dir,
                                    &vrep,
                                    None,
                                    &mut state.claimed_protected_paths,
                                );
                                let mut ignored_scratch = Vec::new();
                                let mut ignored_missing_scratch = Vec::new();
                                record_par2_covered_paths(
                                    &job.work_dir,
                                    &set,
                                    &vrep,
                                    None,
                                    &mut state.par2_broken_covered_paths,
                                    &mut ignored_scratch,
                                    &mut ignored_missing_scratch,
                                );
                                state.par2_verify_reports.push(vrep);
                                all_sets_ok = false;
                                any_par2_set_failed = true;
                                continue;
                            }
                            UnrepairablePar2Decision::Abort(msg) => {
                                state.par2_verify_reports.push(vrep);
                                return Ok(VerifyStageOutcome::Finish(Box::new(
                                    fail_postproc_with_script(
                                        cfg,
                                        job,
                                        1,
                                        primary_group,
                                        script_ctx,
                                        faults,
                                        msg,
                                        std::mem::take(stages),
                                    )
                                    .await,
                                )));
                            }
                        }
                    }

                    if let Some((rrep, repair_elapsed_ms)) = repair {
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
                            let t_db = Instant::now();
                            sync_par2_renamed_job_files(store, &job.nzo_id, &job.work_dir, &vrep);
                            state.pp_db_commit_us = state
                                .pp_db_commit_us
                                .saturating_add(duration_us(t_db.elapsed()));
                            record_par2_covered_paths(
                                &job.work_dir,
                                &set,
                                &vrep,
                                Some(&rrep),
                                &mut state.par2_covered_paths,
                                &mut state.par2_reconstructed_from_scratch_specs,
                                &mut state.par2_ignored_missing_specs,
                            );
                        }
                        file_snapshot.invalidate();
                        verify_actions.push(format_par2_repair_action(
                            "Reconstructed/realigned",
                            "Repaired",
                            &vrep,
                            &rrep,
                        ));
                        record_claimed_protected_paths(
                            &job.work_dir,
                            &vrep,
                            Some(&rrep),
                            &mut state.claimed_protected_paths,
                        );
                        state.par2_repair_reports.push(rrep);
                    } else {
                        record_claimed_protected_paths(
                            &job.work_dir,
                            &vrep,
                            None,
                            &mut state.claimed_protected_paths,
                        );
                        record_par2_covered_paths(
                            &job.work_dir,
                            &set,
                            &vrep,
                            None,
                            &mut state.par2_covered_paths,
                            &mut state.par2_reconstructed_from_scratch_specs,
                            &mut state.par2_ignored_missing_specs,
                        );
                    }
                } else {
                    record_claimed_protected_paths(
                        &job.work_dir,
                        &vrep,
                        None,
                        &mut state.claimed_protected_paths,
                    );
                    record_par2_covered_paths(
                        &job.work_dir,
                        &set,
                        &vrep,
                        None,
                        &mut state.par2_covered_paths,
                        &mut state.par2_reconstructed_from_scratch_specs,
                        &mut state.par2_ignored_missing_specs,
                    );
                }

                processed_par2_set_stats.push((
                    sid,
                    set.files.len(),
                    vrep.total_slices.max(set.total_input_slices()),
                    set.slice_size,
                ));
                state.par2_verify_reports.push(vrep);
                all_sets_ok &= true;
            }
        }
        collect_obfuscated_par2_allowances(
            &processed_par2_set_stats,
            &par2_sources_by_set,
            &state.claimed_protected_paths,
            &mut state.obfuscated_par2_allowances,
            &mut state.missing_obf_index_max_bytes,
        );
        state.verified_ok = all_sets_ok;
        stages.push(StageLogEntry {
            name: "Repair".into(),
            actions: verify_actions,
        });
    } else if !verify_actions.is_empty() {
        append_repair_stage_actions(stages, verify_actions);
    }

    let sfv_rar_stage_start = Instant::now();
    if let Some(res) = run_uncovered_rar_recovery(
        cfg,
        store,
        job,
        cancel,
        fast_lane,
        file_snapshot,
        &mut state.outer_rar_recovery_attempted,
        &mut state.had_rar_repair,
        &mut state.verified_ok,
        any_par2_set_failed,
        &state.par2_covered_paths,
        &state.par2_broken_covered_paths,
        &state.broken_output_files,
        &state.par2_detected_paths,
        &state.claimed_protected_paths,
        &mut state.rar_repaired_paths,
        stages,
        &mut state.par2_repair_us,
        &mut state.pp_db_commit_us,
    )
    .await?
    {
        return Ok(VerifyStageOutcome::Finish(Box::new(res)));
    }

    if par2_paths.is_empty() {
        if let Some(res) = run_sfv_fallback(
            cfg,
            job,
            primary_group,
            script_ctx,
            faults,
            file_snapshot,
            &state.rar_repaired_paths,
            &mut state.sfv_verified_siblings,
            &mut state.verified_ok,
            stages,
        )
        .await?
        {
            return Ok(VerifyStageOutcome::Finish(Box::new(res)));
        }
    }
    state.sfv_rar_verify_us = state
        .sfv_rar_verify_us
        .saturating_add(duration_us(sfv_rar_stage_start.elapsed()));

    Ok(VerifyStageOutcome::Continue(Box::new(state)))
}
