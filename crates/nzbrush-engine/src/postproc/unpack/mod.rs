mod extract;
mod outer;
#[path = "../parallel_unpack.rs"]
mod parallel_unpack;
mod passwords;

pub(super) use extract::{UnpackStageOutcome, UnpackStageOutput};
pub(crate) use passwords::{
    append_extra_nzb_meta_passwords, load_job_nzb_meta_passwords, unpack_filename_password,
};

use super::archive_ops::{
    collect_rar_candidates, configured_entrypoints, find_archive_entrypoints_with_passwords,
    needs_pre_unpack_rar_recovery, needs_pre_unpack_rar_recovery_excluding,
    run_rar_recovery_in_dir,
};
use super::du_reuse::{
    evaluate_direct_unpack_reuse_for_job_with_sets_ex, invalidate_rar_repaired_reusable_sets,
    try_prepare_target_fs_unpack_staging, DirectUnpackReusableSet, DirectUnpackReuseDecision,
    PartialReuseSlotsGuard,
};
use super::fs_ops::{
    find_par2_files, insert_normalized_path, list_non_meta_files, paths_refer_to_same_file,
    sanitize_error_paths_for_config, StagingDirGuard,
};
use super::par2_helpers::{append_repair_stage_actions, record_rar_repaired_paths};
use super::publish::persist_postproc_checkpoint;
use super::PostProcResult;
use crate::fault::FaultInjector;
use crate::scripts::PostProcScriptContext;
use extract::{
    apply_outer_extract_outcome, extract_archive_with_rar_retry, record_direct_unpack_reuse_report,
    ExtractRetryScope, OuterUnpackFoldCtx,
};
use nzbrush_core::archive::{
    register_unpack_par2_cache, resolve_password_candidates, ExtractOptions, ExtractReport,
    ScopedUnpackPar2CacheGuard,
};
use nzbrush_core::config::{Config, PostProcessLevel};
use nzbrush_core::error::{NzbError, Result};
use nzbrush_core::par2::{NestedPar2Cache, Par2RepairReport, Par2VerifyReport};
use nzbrush_core::sorting::collect_files_recursive;
use nzbrush_core::state::{JobRecord, JobStatus, StageLogEntry, StateStore};
use outer::{
    prescan_archives_into_nested_par2_cache, unpack_outer_archives_sequential,
    unpack_outer_archives_with_partial_reuse, verify_and_repair_nested_par2_stage,
};
use passwords::{summarize_archive_sets, summarize_password_sources};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Instant;

#[allow(clippy::too_many_arguments)]
#[cfg_attr(not(test), allow(dead_code))]
pub(super) async fn run_unpack_stage(
    cfg: &Config,
    store: &Arc<StateStore>,
    job: &mut JobRecord,
    verifying_baseline: Option<&JobRecord>,
    primary_group: &str,
    direct_unpack_report: Option<ExtractReport>,
    indexer_header_pw: Option<&str>,
    faults: &FaultInjector,
    cancel: &Arc<AtomicBool>,
    verified_ok: bool,
    had_rar_repair: bool,
    outer_rar_recovery_attempted: &mut bool,
    par2_verify_reports: &mut Vec<Par2VerifyReport>,
    par2_repair_reports: &mut Vec<Par2RepairReport>,
    stages: &mut Vec<StageLogEntry>,
    partial_broken_reasons: &mut Vec<String>,
    partial_broken_pp_status: &mut i32,
    broken_output_files: &mut HashSet<PathBuf>,
    rar_repaired_paths: &mut HashSet<PathBuf>,
    script_ctx: &mut PostProcScriptContext,
) -> Result<UnpackStageOutcome> {
    run_unpack_stage_for_lane(
        cfg,
        store,
        job,
        verifying_baseline,
        primary_group,
        direct_unpack_report,
        indexer_header_pw,
        faults,
        cancel,
        false,
        verified_ok,
        had_rar_repair,
        outer_rar_recovery_attempted,
        par2_verify_reports,
        par2_repair_reports,
        stages,
        partial_broken_reasons,
        partial_broken_pp_status,
        broken_output_files,
        rar_repaired_paths,
        script_ctx,
    )
    .await
}

#[derive(Debug, Clone, Copy)]
enum Phase {
    Setup,
    Password,
    Reuse,
    Outer,
    NestedPar2,
    Recursive,
}

struct UnpackTimings {
    id: String,
    fast_lane: bool,
    used_direct_unpack: bool,
    phase: Phase,
    started: Instant,
    elapsed_ms: [u64; 6],
    outcome: &'static str,
}

impl UnpackTimings {
    fn finish(&mut self, result: &Result<UnpackStageOutcome>) {
        self.outcome = match result {
            Ok(UnpackStageOutcome::Continue(output)) => {
                self.used_direct_unpack = output.used_direct_unpack;
                if matches!(self.phase, Phase::Setup) {
                    "skipped"
                } else {
                    "success"
                }
            }
            Ok(UnpackStageOutcome::Finish(reason)) => match reason {
                PostProcResult::DeferToStandardLane { .. } => "deferred",
                PostProcResult::Failed { .. } => "failed",
                PostProcResult::Paused { .. } => "paused",
                PostProcResult::Completed { .. } => "completed",
                PostProcResult::CompletedPartial { .. } => "partial",
            },
            Err(NzbError::Cancelled) => "cancelled",
            Err(_) => "error",
        };
    }

    fn advance(&mut self, next: Phase) {
        let now = Instant::now();
        self.elapsed_ms[self.phase as usize] = (now - self.started).as_millis() as u64;
        self.started = now;
        self.phase = next;
    }
}

impl Drop for UnpackTimings {
    fn drop(&mut self) {
        self.advance(self.phase);
        if std::thread::panicking() {
            self.outcome = "panic";
        }
        let [setup_ms, password_lookup_ms, reuse_stage_ms, outer_stage_ms, initial_nested_par2_ms, recursive_stage_ms] =
            self.elapsed_ms;
        tracing::info!(
            component = "unpack", nzo_id = %self.id,
            fast_lane = self.fast_lane, used_direct_unpack = self.used_direct_unpack,
            phase = ?self.phase, outcome = self.outcome, setup_ms, password_lookup_ms,
            reuse_stage_ms, outer_stage_ms, initial_nested_par2_ms, recursive_stage_ms,
            "Unpack stage timings"
        );
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_unpack_stage_for_lane(
    cfg: &Config,
    store: &Arc<StateStore>,
    job: &mut JobRecord,
    verifying_baseline: Option<&JobRecord>,
    primary_group: &str,
    direct_unpack_report: Option<ExtractReport>,
    indexer_header_pw: Option<&str>,
    faults: &FaultInjector,
    cancel: &Arc<AtomicBool>,
    fast_lane: bool,
    verified_ok: bool,
    had_rar_repair: bool,
    outer_rar_recovery_attempted: &mut bool,
    par2_verify_reports: &mut Vec<Par2VerifyReport>,
    par2_repair_reports: &mut Vec<Par2RepairReport>,
    stages: &mut Vec<StageLogEntry>,
    partial_broken_reasons: &mut Vec<String>,
    partial_broken_pp_status: &mut i32,
    broken_output_files: &mut HashSet<PathBuf>,
    rar_repaired_paths: &mut HashSet<PathBuf>,
    script_ctx: &mut PostProcScriptContext,
) -> Result<UnpackStageOutcome> {
    let mut timing = UnpackTimings {
        id: job.nzo_id.clone(),
        fast_lane,
        used_direct_unpack: false,
        phase: Phase::Setup,
        started: Instant::now(),
        elapsed_ms: [0; 6],
        // A dropped future never reaches the result classification below.
        outcome: "cancelled",
    };
    let result = run_timed_unpack(
        cfg,
        store,
        job,
        verifying_baseline,
        primary_group,
        direct_unpack_report,
        indexer_header_pw,
        faults,
        cancel,
        fast_lane,
        verified_ok,
        had_rar_repair,
        outer_rar_recovery_attempted,
        par2_verify_reports,
        par2_repair_reports,
        stages,
        partial_broken_reasons,
        partial_broken_pp_status,
        broken_output_files,
        rar_repaired_paths,
        script_ctx,
        &mut timing,
    )
    .await;
    timing.finish(&result);
    result
}

#[allow(clippy::too_many_arguments)]
async fn run_timed_unpack(
    cfg: &Config,
    store: &Arc<StateStore>,
    job: &mut JobRecord,
    verifying_baseline: Option<&JobRecord>,
    primary_group: &str,
    direct_unpack_report: Option<ExtractReport>,
    indexer_header_pw: Option<&str>,
    faults: &FaultInjector,
    cancel: &Arc<AtomicBool>,
    fast_lane: bool,
    verified_ok: bool,
    had_rar_repair: bool,
    outer_rar_recovery_attempted: &mut bool,
    par2_verify_reports: &mut Vec<Par2VerifyReport>,
    par2_repair_reports: &mut Vec<Par2RepairReport>,
    stages: &mut Vec<StageLogEntry>,
    partial_broken_reasons: &mut Vec<String>,
    partial_broken_pp_status: &mut i32,
    broken_output_files: &mut HashSet<PathBuf>,
    rar_repaired_paths: &mut HashSet<PathBuf>,
    script_ctx: &mut PostProcScriptContext,
    timing: &mut UnpackTimings,
) -> Result<UnpackStageOutcome> {
    super::sync_live_user_edits_with_baseline(store, job, verifying_baseline);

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

    let direct_unpack_report = direct_unpack_report.filter(|_| cfg.enable_unrar);
    if !skip_unpack && job.pp_level.as_i32() >= PostProcessLevel::Unpack.as_i32() {
        if fast_lane && direct_unpack_report.is_none() {
            return Ok(UnpackStageOutcome::Finish(
                PostProcResult::DeferToStandardLane {
                    reason: "direct_unpack_report_missing".into(),
                    updated_direct_unpack_report: None,
                },
            ));
        }
        if !fast_lane && job.status != JobStatus::Unpacking {
            job.status = JobStatus::Unpacking;
            crate::postproc::priority::stage(job.status);
            let _ = store.update_job_progress(job);
        }
        let had_du_par2_cache = direct_unpack_report
            .as_ref()
            .and_then(|r| r.nested_par2_cache.as_ref())
            .is_some();
        let mut nested_par2_cache = direct_unpack_report
            .as_ref()
            .and_then(|r| r.nested_par2_cache.clone())
            .unwrap_or_else(|| Arc::new(Mutex::new(NestedPar2Cache::new())));
        let mut _unpack_cache_guard: Option<ScopedUnpackPar2CacheGuard> = None;
        let mut unpack_actions = Vec::new();
        timing.advance(Phase::Password);
        let name_pw = unpack_filename_password(job);
        let nzb_meta_pws = load_job_nzb_meta_passwords(store, job);
        let mut passwords = resolve_password_candidates(
            job.password.as_deref(),
            name_pw.as_deref(),
            nzb_meta_pws.first().map(String::as_str),
            indexer_header_pw,
            cfg.password_file.as_deref(),
        );
        if nzb_meta_pws.len() > 1 {
            append_extra_nzb_meta_passwords(&mut passwords, &nzb_meta_pws[1..]);
        }

        timing.advance(Phase::Reuse);
        // Reuse Direct Unpack results when no byte-level repair occurred on a set (including pure
        // zero-copy PAR2 atomic renames and selective per-set PartialReuse across multi-set jobs).
        let mut partial_reuse_sets: Vec<DirectUnpackReusableSet> = Vec::new();
        if let Some(mut du_rep) = direct_unpack_report {
            _unpack_cache_guard = Some(register_unpack_par2_cache(
                &unpack_staging,
                Arc::clone(&nested_par2_cache),
            ));
            let decision = evaluate_direct_unpack_reuse_for_job_with_sets_ex(
                &job.work_dir,
                &unpack_staging,
                &mut du_rep,
                par2_repair_reports,
                had_rar_repair,
                rar_repaired_paths,
                *partial_broken_pp_status,
                &passwords,
                Some(&job.name),
                fast_lane,
            );
            // Emit before branching: the fast lane can defer or fail here.
            tracing::info!(
                component = "unpack", nzo_id = %job.nzo_id,
                fast_lane, password_lookup_ms = timing.elapsed_ms[Phase::Password as usize],
                reuse_check_ms = timing.started.elapsed().as_millis() as u64,
                "Direct Unpack reuse evaluation"
            );
            match decision? {
                DirectUnpackReuseDecision::Reuse {
                    remapped_sources,
                    renamed_volumes,
                } => {
                    if fast_lane {
                        if cfg.process_unpacked_par2
                            && unpack_staging.exists()
                            && !find_par2_files(&unpack_staging)?.is_empty()
                        {
                            return Ok(UnpackStageOutcome::Finish(
                                PostProcResult::DeferToStandardLane {
                                    reason: "nested_par2_detected".into(),
                                    updated_direct_unpack_report: Some(Box::new(du_rep)),
                                },
                            ));
                        }
                        if cfg.recursive_unpack
                            && (!find_archive_entrypoints_with_passwords(
                                &du_rep.extracted_files,
                                &passwords,
                            )
                            .is_empty()
                                || needs_pre_unpack_rar_recovery(&du_rep.extracted_files, &[]))
                        {
                            return Ok(UnpackStageOutcome::Finish(
                                PostProcResult::DeferToStandardLane {
                                    reason: "nested_archive_detected".into(),
                                    updated_direct_unpack_report: Some(Box::new(du_rep)),
                                },
                            ));
                        }
                        if job.status != JobStatus::Unpacking {
                            job.status = JobStatus::Unpacking;
                            crate::postproc::priority::stage(job.status);
                            let _ = store.update_job_progress(job);
                        }
                    }
                    used_direct_unpack = true;
                    timing.used_direct_unpack = true;
                    if cfg.process_unpacked_par2 && !had_du_par2_cache {
                        nested_par2_cache
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .register_existing_par2_files_in_dir(&unpack_staging);
                    }
                    let direct_unpack_mode = if renamed_volumes > 0 {
                        "reused_after_zero_copy_rename"
                    } else {
                        "reused"
                    };
                    let action = if renamed_volumes > 0 {
                        format!(
                            "Direct Unpack completed ({} file(s) extracted; reused after {} zero-copy PAR2 rename(s))",
                            du_rep.extracted_files.len(),
                            renamed_volumes
                        )
                    } else {
                        format!(
                            "Direct Unpack completed ({} file(s) extracted)",
                            du_rep.extracted_files.len()
                        )
                    };
                    record_direct_unpack_reuse_report(
                        &job.nzo_id,
                        direct_unpack_mode,
                        None,
                        renamed_volumes,
                        &du_rep,
                        remapped_sources,
                        &passwords,
                        job.password.as_deref(),
                        script_ctx,
                        &mut extracted_any,
                        &mut expected_extracted_files,
                        &mut archive_source_files,
                        &mut unpack_actions,
                        action,
                    );
                }
                DirectUnpackReuseDecision::PartialReuse {
                    reusable_sets,
                    invalidated_sets,
                } => {
                    if fast_lane {
                        return Ok(UnpackStageOutcome::Finish(
                            PostProcResult::DeferToStandardLane {
                                reason: "direct_unpack_partial_reuse".into(),
                                updated_direct_unpack_report: None,
                            },
                        ));
                    }
                    tracing::info!(
                        component = "unpack",
                        nzo_id = %job.nzo_id,
                        direct_unpack = "partial_reuse",
                        reusable_sets = reusable_sets.len(),
                        invalidated_sets,
                        "Selectively reusing intact Direct Unpack archive set(s)"
                    );
                    partial_reuse_sets = reusable_sets;
                }
                DirectUnpackReuseDecision::Fallback { reason } => {
                    if fast_lane {
                        return Ok(UnpackStageOutcome::Finish(
                            PostProcResult::DeferToStandardLane {
                                reason: format!("direct_unpack_fallback({reason})"),
                                updated_direct_unpack_report: None,
                            },
                        ));
                    }
                    _unpack_cache_guard = None;
                    nested_par2_cache = Arc::new(Mutex::new(NestedPar2Cache::new()));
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

        timing.advance(Phase::Outer);
        if !used_direct_unpack {
            let _partial_slot_guard = PartialReuseSlotsGuard::new(&partial_reuse_sets);
            // Clear any stale `_UNPACK_` staging directory left behind by a prior crashed or
            // interrupted run when no validated `PartialReuse` slots are parked inside it.
            if partial_reuse_sets.is_empty() && unpack_staging.exists() {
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
                configured_entrypoints(&work_files, &passwords, Some(&job.name), Some(cfg));

            let mut reusable_sources_excl: HashSet<PathBuf> = HashSet::new();
            for rs in &partial_reuse_sets {
                for src in &rs.remapped_sources {
                    insert_normalized_path(&mut reusable_sources_excl, src.clone());
                }
            }

            // Pre-unpack RAR recovery when `.rev` volumes can reconstruct a missing first volume
            // or a `.rar` volume has a corrupted header signature repairable via embedded RR / `.rev`.
            let needs_pre_rar_rec = if partial_reuse_sets.is_empty() {
                needs_pre_unpack_rar_recovery(&work_files, &first_archives)
            } else {
                needs_pre_unpack_rar_recovery_excluding(
                    &work_files,
                    &first_archives,
                    &reusable_sources_excl,
                )
            };
            if cfg.enable_unrar && !*outer_rar_recovery_attempted && needs_pre_rar_rec {
                *outer_rar_recovery_attempted = true;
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
                    crate::postproc::priority::stage(job.status);
                    let _ = store.update_job_progress(job);
                }
                let rrep = run_rar_recovery_in_dir(&job.work_dir, rar_cands, cancel).await?;
                if rrep.did_repair() {
                    record_rar_repaired_paths(&job.work_dir, &rrep, rar_repaired_paths);
                    invalidate_rar_repaired_reusable_sets(
                        &mut partial_reuse_sets,
                        rar_repaired_paths,
                        Some(&nested_par2_cache),
                    );
                    let sanitized: Vec<String> = rrep
                        .actions
                        .iter()
                        .map(|a| sanitize_error_paths_for_config(a, cfg))
                        .collect();
                    unpack_actions.extend(sanitized.iter().cloned());
                    append_repair_stage_actions(stages, sanitized);
                    work_files = list_non_meta_files(&job.work_dir)?;
                    first_archives =
                        configured_entrypoints(&work_files, &passwords, Some(&job.name), Some(cfg));
                }
                if job.status != JobStatus::Unpacking {
                    job.status = JobStatus::Unpacking;
                    crate::postproc::priority::stage(job.status);
                    let _ = store.update_job_progress(job);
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
                if partial_reuse_sets.is_empty() {
                    if let Some(remote_unpack) =
                        try_prepare_target_fs_unpack_staging(cfg, job, faults)
                    {
                        remote_staging_guard.track(remote_unpack.clone());
                        unpack_staging = remote_unpack;
                        unpack_on_target_fs = true;
                    }
                }
                let pw_sources = summarize_password_sources(&passwords);
                tracing::info!(
                    component = "unpack",
                    nzo_id = %job.nzo_id,
                    sets = first_archives.len(),
                    reusable_du_sets = partial_reuse_sets.len(),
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
                _unpack_cache_guard = Some(register_unpack_par2_cache(
                    &unpack_staging,
                    Arc::clone(&nested_par2_cache),
                ));
                let archives_to_prescan: Vec<PathBuf> = if partial_reuse_sets.is_empty() {
                    first_archives.clone()
                } else {
                    first_archives
                        .iter()
                        .filter(|arch| {
                            !partial_reuse_sets.iter().any(|rs| {
                                rs.entrypoint == **arch
                                    || paths_refer_to_same_file(&rs.entrypoint, arch)
                            })
                        })
                        .cloned()
                        .collect()
                };
                if cfg.process_unpacked_par2 && !archives_to_prescan.is_empty() {
                    prescan_archives_into_nested_par2_cache(
                        &archives_to_prescan,
                        &work_files,
                        &unpack_staging,
                        false,
                        cfg.flat_unpack,
                        &passwords,
                        &nested_par2_cache,
                        &unpack_staging,
                        cancel,
                    )
                    .await?;
                }
                let concurrency = parallel_unpack::parallel_concurrency_for(first_archives.len());
                let mut fold_ctx = OuterUnpackFoldCtx {
                    cfg,
                    store,
                    job,
                    primary_group,
                    passwords: &passwords,
                    pw_sources: &pw_sources,
                    faults,
                    cancel,
                    unpack_staging: &unpack_staging,
                    outer_rar_recovery_attempted,
                    stages,
                    unpack_actions: &mut unpack_actions,
                    partial_broken_reasons,
                    partial_broken_pp_status,
                    broken_output_files,
                    rar_repaired_paths,
                    script_ctx,
                    extracted_any: &mut extracted_any,
                    expected_extracted_files: &mut expected_extracted_files,
                    archive_source_files: &mut archive_source_files,
                };
                let finish_opt = if !partial_reuse_sets.is_empty() {
                    unpack_outer_archives_with_partial_reuse(
                        &first_archives,
                        &mut work_files,
                        &mut partial_reuse_sets,
                        &nested_par2_cache,
                        &mut used_direct_unpack,
                        &mut fold_ctx,
                    )
                    .await?
                } else if concurrency >= 2 {
                    parallel_unpack::unpack_outer_archives_parallel(
                        &first_archives,
                        &mut work_files,
                        concurrency,
                        &mut fold_ctx,
                    )
                    .await?
                } else {
                    unpack_outer_archives_sequential(
                        &first_archives,
                        &mut work_files,
                        &mut fold_ctx,
                    )
                    .await?
                };
                _partial_slot_guard.cleanup_now();
                if let Some(finish) = finish_opt {
                    return Ok(UnpackStageOutcome::Finish(finish));
                }
            }
        }

        // Nested PAR2 verification & repair inside `_UNPACK_` (before recursive unpack or publish).
        timing.advance(Phase::NestedPar2);
        let mut processed_inner_par2_sets: HashSet<(PathBuf, [u8; 16])> = HashSet::new();
        if extracted_any && unpack_staging.exists() {
            if let Some(failed) = verify_and_repair_nested_par2_stage(
                cfg,
                store,
                job,
                primary_group,
                faults,
                script_ctx,
                &unpack_staging,
                &nested_par2_cache,
                &mut processed_inner_par2_sets,
                &mut expected_extracted_files,
                &mut unpack_actions,
                par2_verify_reports,
                par2_repair_reports,
                stages,
                partial_broken_reasons,
                partial_broken_pp_status,
                broken_output_files,
                cancel,
            )
            .await?
            {
                return Ok(UnpackStageOutcome::Finish(failed));
            }
        }

        // Recursive unpack of nested archives inside `_UNPACK_`
        timing.advance(Phase::Recursive);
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
                    if !cfg.enable_unrar || rar_recovery_attempted_dirs.contains(&ndir) {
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
                        let rrep = match run_rar_recovery_in_dir(&ndir, rar_cands, cancel).await {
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
                    configured_entrypoints(&inner_files, &passwords, None, Some(cfg))
                        .into_iter()
                        .filter(|p| attempted_nested.insert(p.clone()))
                        .collect();
                if nested.is_empty() {
                    break;
                }
                if _unpack_cache_guard.is_none() {
                    _unpack_cache_guard = Some(register_unpack_par2_cache(
                        &unpack_staging,
                        Arc::clone(&nested_par2_cache),
                    ));
                }
                if cfg.process_unpacked_par2 {
                    prescan_archives_into_nested_par2_cache(
                        &nested,
                        &inner_files,
                        &unpack_staging,
                        true,
                        cfg.flat_unpack,
                        &passwords,
                        &nested_par2_cache,
                        &unpack_staging,
                        cancel,
                    )
                    .await?;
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
                let extract_opts = ExtractOptions {
                    preserve_rar_mtime: !cfg.ignore_unrar_dates,
                    flat: cfg.flat_unpack,
                    keep_broken: cfg.keep_broken_archives,
                };
                let mut unpacked_round = false;
                {
                    let mut fold_ctx = OuterUnpackFoldCtx {
                        cfg,
                        store,
                        job,
                        primary_group,
                        passwords: &passwords,
                        pw_sources: &pw_sources,
                        faults,
                        cancel,
                        unpack_staging: &unpack_staging,
                        outer_rar_recovery_attempted,
                        stages,
                        unpack_actions: &mut unpack_actions,
                        partial_broken_reasons,
                        partial_broken_pp_status,
                        broken_output_files,
                        rar_repaired_paths,
                        script_ctx,
                        extracted_any: &mut extracted_any,
                        expected_extracted_files: &mut expected_extracted_files,
                        archive_source_files: &mut archive_source_files,
                    };
                    for arch in nested {
                        let parent = arch.parent().unwrap_or(&unpack_staging).to_path_buf();
                        if let Some(finish) = extract_archive_with_rar_retry(
                            &arch,
                            &mut inner_files,
                            extract_opts,
                            &mut fold_ctx,
                            ExtractRetryScope::Nested {
                                depth,
                                parent_dir: &parent,
                                rar_recovery_attempted_dirs: &mut rar_recovery_attempted_dirs,
                                nested_par2_cache: &nested_par2_cache,
                                unpacked_round: &mut unpacked_round,
                                used_direct_unpack,
                                verified_ok,
                            },
                        )
                        .await?
                        {
                            return Ok(UnpackStageOutcome::Finish(finish));
                        }
                    }
                }
                if !unpacked_round {
                    break;
                }

                // Verify and repair any newly extracted inner PAR2 sets before the next unpack depth.
                if let Some(failed) = verify_and_repair_nested_par2_stage(
                    cfg,
                    store,
                    job,
                    primary_group,
                    faults,
                    script_ctx,
                    &unpack_staging,
                    &nested_par2_cache,
                    &mut processed_inner_par2_sets,
                    &mut expected_extracted_files,
                    &mut unpack_actions,
                    par2_verify_reports,
                    par2_repair_reports,
                    stages,
                    partial_broken_reasons,
                    partial_broken_pp_status,
                    broken_output_files,
                    cancel,
                )
                .await?
                {
                    return Ok(UnpackStageOutcome::Finish(failed));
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

    Ok(UnpackStageOutcome::Continue(UnpackStageOutput {
        unpack_staging,
        unpack_on_target_fs,
        remote_staging_guard,
        used_direct_unpack,
        archive_source_files,
        expected_extracted_files,
        extracted_any,
    }))
}

#[test]
fn unpack_timing_preserves_phase_on_defer_and_error() {
    let mut t = UnpackTimings {
        id: "test".into(),
        fast_lane: true,
        used_direct_unpack: false,
        phase: Phase::Setup,
        started: nzbrush_test_support::Stopwatch::start().started_at()
            - std::time::Duration::from_millis(40),

        elapsed_ms: [0; 6],
        outcome: "cancelled",
    };
    t.advance(Phase::Reuse);
    t.finish(&Ok(UnpackStageOutcome::Finish(
        PostProcResult::DeferToStandardLane {
            reason: String::new(),
            updated_direct_unpack_report: None,
        },
    )));
    assert_eq!(t.outcome, "deferred");
    assert!(t.elapsed_ms[0] >= 40);
    assert_eq!(t.elapsed_ms[1], 0);
    t.finish(&Err(NzbError::Storage(String::new())));
    assert_eq!(t.outcome, "error");
    t.finish(&Err(NzbError::Cancelled));
    assert_eq!(t.outcome, "cancelled");
    assert!(matches!(t.phase, Phase::Reuse));
}
