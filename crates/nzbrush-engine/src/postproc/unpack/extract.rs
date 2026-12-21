use super::super::archive_ops::{
    collect_rar_candidates, find_archive_entrypoints_with_passwords, record_extract_password_meta,
    run_extract_in_blocking, run_rar_recovery_in_dir,
};
use super::super::du_reuse::{invalidate_rar_repaired_reusable_sets, DirectUnpackReusableSet};
use super::super::fs_ops::{
    insert_normalized_path, list_non_meta_files, path_matches_path_set,
    sanitize_error_paths_for_config, StagingDirGuard,
};
use super::super::par2_helpers::{append_repair_stage_actions, record_rar_repaired_paths};
use super::super::publish::{fail_postproc_with_script, persist_postproc_checkpoint};
use super::super::PostProcResult;
use super::passwords::{archive_format_label, file_len_or_zero};
use crate::fault::FaultInjector;
use crate::scripts::PostProcScriptContext;
use nzbrush_core::archive::{
    detect_archive_format, ArchiveFormat, ExtractOptions, ExtractOutcome, ExtractReport,
    PasswordCandidate,
};
use nzbrush_core::config::{Config, EncryptedArchivePolicy};
use nzbrush_core::error::{NzbError, Result};
use nzbrush_core::par2::NestedPar2Cache;
use nzbrush_core::sorting::collect_files_recursive;
use nzbrush_core::state::{JobRecord, JobStatus, StageLogEntry, StateStore};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

pub(in crate::postproc) struct UnpackStageOutput {
    pub(in crate::postproc) unpack_staging: PathBuf,
    pub(in crate::postproc) unpack_on_target_fs: bool,
    pub(in crate::postproc) remote_staging_guard: StagingDirGuard,
    pub(in crate::postproc) used_direct_unpack: bool,
    pub(in crate::postproc) archive_source_files: HashSet<PathBuf>,
    pub(in crate::postproc) expected_extracted_files: Vec<PathBuf>,
    pub(in crate::postproc) extracted_any: bool,
}

pub(in crate::postproc) enum UnpackStageOutcome {
    Continue(UnpackStageOutput),
    Finish(PostProcResult),
}

pub(super) struct OuterUnpackFoldCtx<'a> {
    pub cfg: &'a Config,
    pub store: &'a Arc<StateStore>,
    pub job: &'a mut JobRecord,
    pub primary_group: &'a str,
    pub passwords: &'a [PasswordCandidate],
    pub pw_sources: &'a str,
    pub faults: &'a FaultInjector,
    pub cancel: &'a Arc<AtomicBool>,
    pub unpack_staging: &'a Path,
    pub outer_rar_recovery_attempted: &'a mut bool,
    pub stages: &'a mut Vec<StageLogEntry>,
    pub unpack_actions: &'a mut Vec<String>,
    pub partial_broken_reasons: &'a mut Vec<String>,
    pub partial_broken_pp_status: &'a mut i32,
    pub broken_output_files: &'a mut HashSet<PathBuf>,
    pub rar_repaired_paths: &'a mut HashSet<PathBuf>,
    pub script_ctx: &'a mut PostProcScriptContext,
    pub extracted_any: &'a mut bool,
    pub expected_extracted_files: &'a mut Vec<PathBuf>,
    pub archive_source_files: &'a mut HashSet<PathBuf>,
}

pub(super) fn verify_extracted_files_present(files: &[PathBuf], err_context: &str) -> Result<()> {
    for ef in files {
        if !ef.is_file() {
            return Err(NzbError::Storage(format!(
                "{err_context}: {}",
                ef.file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "unknown".into())
            )));
        }
    }
    Ok(())
}

fn compute_extract_report_metrics(
    rep: &ExtractReport,
    passwords: &[PasswordCandidate],
) -> (u64, usize) {
    let extracted_bytes: u64 = rep
        .extracted_files
        .iter()
        .map(|p| file_len_or_zero(p))
        .sum();
    let nested_archives =
        find_archive_entrypoints_with_passwords(&rep.extracted_files, passwords).len();
    (extracted_bytes, nested_archives)
}

fn push_unpack_action_with_collisions(
    unpack_actions: &mut Vec<String>,
    action: String,
    collision_renames: usize,
) {
    unpack_actions.push(action);
    if collision_renames > 0 {
        unpack_actions.push(format!(
            "Renamed {collision_renames} colliding archive member(s)"
        ));
    }
}

#[allow(clippy::too_many_arguments)]
fn record_outer_extract_files(
    rep: &ExtractReport,
    sources: impl IntoIterator<Item = PathBuf>,
    normalize_sources: bool,
    passwords: &[PasswordCandidate],
    job_pw: Option<&str>,
    script_ctx: &mut PostProcScriptContext,
    extracted_any: &mut bool,
    expected_extracted_files: &mut Vec<PathBuf>,
    archive_source_files: &mut HashSet<PathBuf>,
) {
    *extracted_any = true;
    expected_extracted_files.extend(rep.extracted_files.iter().cloned());
    record_extract_password_meta(rep, passwords, job_pw, script_ctx);
    for src in sources {
        if normalize_sources {
            insert_normalized_path(archive_source_files, src);
        } else {
            archive_source_files.insert(src);
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn record_direct_unpack_reuse_report(
    nzo_id: &str,
    direct_unpack_mode: &str,
    arch_name: Option<&str>,
    renamed_volumes: usize,
    rep: &ExtractReport,
    sources: impl IntoIterator<Item = PathBuf>,
    passwords: &[PasswordCandidate],
    job_pw: Option<&str>,
    script_ctx: &mut PostProcScriptContext,
    extracted_any: &mut bool,
    expected_extracted_files: &mut Vec<PathBuf>,
    archive_source_files: &mut HashSet<PathBuf>,
    unpack_actions: &mut Vec<String>,
    action: String,
) {
    record_outer_extract_files(
        rep,
        sources,
        true,
        passwords,
        job_pw,
        script_ctx,
        extracted_any,
        expected_extracted_files,
        archive_source_files,
    );
    let (extracted_bytes, nested_archives) = compute_extract_report_metrics(rep, passwords);
    tracing::info!(
        component = "unpack",
        nzo_id = %nzo_id,
        direct_unpack = direct_unpack_mode,
        renamed_volumes,
        archive = arch_name.unwrap_or("-"),
        format = archive_format_label(Some(rep.format)),
        volumes = rep.source_volumes.len(),
        extracted_files = rep.extracted_files.len(),
        extracted_bytes,
        nested_archives,
        collision_renames = rep.collision_renames,
        encrypted = rep.encrypted,
        password_source = %rep.used_password_source.as_deref().unwrap_or("none"),
        "Reused Direct Unpack output"
    );
    push_unpack_action_with_collisions(unpack_actions, action, rep.collision_renames);
}

pub(super) fn consume_nested_archive_sources(
    sources: &[PathBuf],
    expected_extracted_files: &mut Vec<PathBuf>,
    nested_par2_cache: &Arc<Mutex<NestedPar2Cache>>,
) {
    let mut removed_inner_sources: HashSet<PathBuf> = HashSet::new();
    for src in sources {
        insert_normalized_path(&mut removed_inner_sources, src.clone());
    }
    expected_extracted_files.retain(|p| !path_matches_path_set(&removed_inner_sources, p));
    let mut cache_guard = nested_par2_cache.lock().unwrap_or_else(|e| e.into_inner());
    for src in sources {
        let _ = std::fs::remove_file(src);
        cache_guard.invalidate_path(src);
    }
}

pub(super) enum ExtractOutcomeScope<'a> {
    Outer,
    Nested {
        depth: usize,
        nested_par2_cache: &'a Arc<Mutex<NestedPar2Cache>>,
        unpacked_round: &'a mut bool,
        used_direct_unpack: bool,
        verified_ok: bool,
    },
}

pub(super) enum ExtractRetryScope<'a> {
    Outer {
        pending_reusable_sets: Option<(
            &'a mut Vec<DirectUnpackReusableSet>,
            &'a Arc<Mutex<NestedPar2Cache>>,
        )>,
    },
    Nested {
        depth: usize,
        parent_dir: &'a Path,
        rar_recovery_attempted_dirs: &'a mut HashSet<PathBuf>,
        nested_par2_cache: &'a Arc<Mutex<NestedPar2Cache>>,
        unpacked_round: &'a mut bool,
        used_direct_unpack: bool,
        verified_ok: bool,
    },
}

pub(super) async fn apply_extract_outcome(
    ctx: &mut OuterUnpackFoldCtx<'_>,
    scope: ExtractOutcomeScope<'_>,
    arch_path: &Path,
    arch_name: &str,
    arch_fmt: Option<ArchiveFormat>,
    extract_elapsed_ms: u64,
    outcome: ExtractOutcome,
) -> Result<Option<PostProcResult>> {
    let arch_fmt_label = archive_format_label(arch_fmt);
    let nested_depth = match &scope {
        ExtractOutcomeScope::Outer => None,
        ExtractOutcomeScope::Nested { depth, .. } => Some(*depth + 1),
    };
    match outcome {
        ExtractOutcome::Success(rep) => {
            let missing_ctx = if nested_depth.is_some() {
                "Nested extracted file disappeared during unpack"
            } else {
                "Extracted file disappeared during unpack"
            };
            verify_extracted_files_present(&rep.extracted_files, missing_ctx)?;
            match scope {
                ExtractOutcomeScope::Outer => {
                    record_outer_extract_files(
                        &rep,
                        rep.source_volumes.iter().cloned(),
                        false,
                        ctx.passwords,
                        ctx.job.password.as_deref(),
                        ctx.script_ctx,
                        ctx.extracted_any,
                        ctx.expected_extracted_files,
                        ctx.archive_source_files,
                    );
                }
                ExtractOutcomeScope::Nested {
                    nested_par2_cache,
                    unpacked_round,
                    ..
                } => {
                    *unpacked_round = true;
                    consume_nested_archive_sources(
                        &rep.source_volumes,
                        ctx.expected_extracted_files,
                        nested_par2_cache,
                    );
                    ctx.expected_extracted_files
                        .extend(rep.extracted_files.iter().cloned());
                }
            }
            let (extracted_bytes, nested_archives) =
                compute_extract_report_metrics(&rep, ctx.passwords);
            tracing::info!(
                component = "unpack",
                nzo_id = %ctx.job.nzo_id,
                depth = nested_depth.unwrap_or(0),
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
            let action = match nested_depth {
                Some(d) => format!(
                    "Recursive unpack depth {d}: {} file(s)",
                    rep.extracted_files.len()
                ),
                None => format!(
                    "Unpacked {:?}: {} file(s) (pw_source={:?})",
                    rep.format,
                    rep.extracted_files.len(),
                    rep.used_password_source
                ),
            };
            push_unpack_action_with_collisions(ctx.unpack_actions, action, rep.collision_renames);
            Ok(None)
        }
        ExtractOutcome::PartialCorrupt { report, reason } => {
            let missing_ctx = if nested_depth.is_some() {
                "Nested extracted file disappeared during partial unpack"
            } else {
                "Extracted file disappeared during partial unpack"
            };
            verify_extracted_files_present(&report.extracted_files, missing_ctx)?;
            match scope {
                ExtractOutcomeScope::Outer => {
                    record_outer_extract_files(
                        &report,
                        report.source_volumes.iter().cloned(),
                        false,
                        ctx.passwords,
                        ctx.job.password.as_deref(),
                        ctx.script_ctx,
                        ctx.extracted_any,
                        ctx.expected_extracted_files,
                        ctx.archive_source_files,
                    );
                }
                ExtractOutcomeScope::Nested {
                    nested_par2_cache,
                    unpacked_round,
                    ..
                } => {
                    *unpacked_round = true;
                    consume_nested_archive_sources(
                        &report.source_volumes,
                        ctx.expected_extracted_files,
                        nested_par2_cache,
                    );
                    ctx.expected_extracted_files
                        .extend(report.extracted_files.iter().cloned());
                }
            }
            ctx.broken_output_files
                .extend(report.corrupt_files.iter().cloned());
            let clean_reason = sanitize_error_paths_for_config(&reason, ctx.cfg);
            tracing::warn!(
                component = "unpack",
                nzo_id = %ctx.job.nzo_id,
                depth = nested_depth.unwrap_or(0),
                format = archive_format_label(Some(report.format)),
                archive = %arch_name,
                error = %clean_reason,
                encrypted_policy = ?ctx.cfg.pause_on_pwrar,
                keep_broken_archives = ctx.cfg.keep_broken_archives,
                retained_files = report.extracted_files.len(),
                broken_files = report.corrupt_files.len(),
                elapsed_ms = extract_elapsed_ms,
                "Archive extraction partially failed (keep_broken_archives)"
            );
            let prefix = match nested_depth {
                Some(d) => format!("Recursive unpack depth {d} partial (keep_broken)"),
                None => "Unpack partial (keep_broken)".to_string(),
            };
            let warn_msg = format!(
                "{prefix}: {clean_reason}; retained {} file(s) ({} marked broken)",
                report.extracted_files.len(),
                report.corrupt_files.len()
            );
            ctx.partial_broken_reasons.push(clean_reason);
            *ctx.partial_broken_pp_status |= 2;
            push_unpack_action_with_collisions(
                ctx.unpack_actions,
                warn_msg.clone(),
                report.collision_renames,
            );
            let _ = ctx.store.record_warning("WARNING", &warn_msg);
            Ok(None)
        }
        ExtractOutcome::Corrupt(err) if nested_depth.is_some() && ctx.cfg.keep_broken_archives => {
            let d = nested_depth.unwrap_or(1);
            let clean_err = sanitize_error_paths_for_config(&err, ctx.cfg);
            tracing::warn!(
                component = "unpack",
                nzo_id = %ctx.job.nzo_id,
                depth = d,
                format = arch_fmt_label,
                archive = %arch_name,
                error = %clean_err,
                encrypted_policy = ?ctx.cfg.pause_on_pwrar,
                keep_broken_archives = ctx.cfg.keep_broken_archives,
                retained_files = 0usize,
                broken_files = 1usize,
                elapsed_ms = extract_elapsed_ms,
                "Nested archive corrupt; continuing due to keep_broken_archives"
            );
            let warn_msg = format!("Recursive unpack depth {d} corrupt (keep_broken): {clean_err}");
            ctx.partial_broken_reasons.push(clean_err);
            *ctx.partial_broken_pp_status |= 2;
            ctx.broken_output_files.insert(arch_path.to_path_buf());
            ctx.unpack_actions.push(warn_msg.clone());
            let _ = ctx.store.record_warning("WARNING", &warn_msg);
            Ok(None)
        }
        ExtractOutcome::WrongPassword { .. } => {
            let _ = std::fs::remove_dir_all(ctx.unpack_staging);
            ctx.script_ctx.encrypted = true;
            tracing::warn!(
                component = "unpack",
                nzo_id = %ctx.job.nzo_id,
                depth = nested_depth.unwrap_or(0),
                format = arch_fmt_label,
                archive = %arch_name,
                error = "wrong_or_missing_password",
                candidates_tried = ctx.passwords.len(),
                password_sources = %ctx.pw_sources,
                encrypted_policy = ?ctx.cfg.pause_on_pwrar,
                keep_broken_archives = ctx.cfg.keep_broken_archives,
                retained_files = 0usize,
                broken_files = 0usize,
                elapsed_ms = extract_elapsed_ms,
                "Archive extraction failed: password required or rejected"
            );
            let prefix = match nested_depth {
                Some(d) => format!("Recursive unpack depth {d} failed"),
                None => "Unpacking failed".to_string(),
            };
            let msg = if ctx.passwords.is_empty() {
                format!("{prefix}, archive requires a password")
            } else {
                let sources: Vec<&str> = ctx.passwords.iter().map(|c| c.source.as_str()).collect();
                format!(
                    "{prefix}: decryption or integrity check failed (tried password sources: {})",
                    sources.join(", ")
                )
            };
            ctx.unpack_actions.push(msg.clone());
            ctx.stages.push(StageLogEntry {
                name: "Unpack".into(),
                actions: std::mem::take(ctx.unpack_actions),
            });
            match ctx.cfg.pause_on_pwrar {
                EncryptedArchivePolicy::Pause => {
                    if let ExtractOutcomeScope::Nested {
                        used_direct_unpack: true,
                        verified_ok,
                        ..
                    } = scope
                    {
                        if let Ok(files) = list_non_meta_files(&ctx.job.work_dir) {
                            if !files.is_empty() {
                                persist_postproc_checkpoint(
                                    ctx.store,
                                    &ctx.job.nzo_id,
                                    &ctx.job.work_dir,
                                    "unpack",
                                    verified_ok,
                                    &files,
                                )
                                .await;
                            }
                        }
                    }
                    Ok(Some(PostProcResult::Paused {
                        reason: msg,
                        stages: std::mem::take(ctx.stages),
                    }))
                }
                EncryptedArchivePolicy::Abort | EncryptedArchivePolicy::Ignore => {
                    let stages = std::mem::take(ctx.stages);
                    Ok(Some(
                        fail_postproc_with_script(
                            ctx.cfg,
                            ctx.job,
                            2,
                            ctx.primary_group,
                            ctx.script_ctx,
                            ctx.faults,
                            msg,
                            stages,
                        )
                        .await,
                    ))
                }
            }
        }
        ExtractOutcome::Corrupt(err) => {
            let _ = std::fs::remove_dir_all(ctx.unpack_staging);
            let msg = match nested_depth {
                Some(d) => format!(
                    "Recursive unpack depth {d} failed: {}",
                    sanitize_error_paths_for_config(&err, ctx.cfg)
                ),
                None => sanitize_error_paths_for_config(&format!("Unpack failed: {err}"), ctx.cfg),
            };
            tracing::error!(
                component = "unpack",
                nzo_id = %ctx.job.nzo_id,
                depth = nested_depth.unwrap_or(0),
                format = arch_fmt_label,
                archive = %arch_name,
                error = %msg,
                encrypted_policy = ?ctx.cfg.pause_on_pwrar,
                keep_broken_archives = ctx.cfg.keep_broken_archives,
                retained_files = 0usize,
                broken_files = 0usize,
                elapsed_ms = extract_elapsed_ms,
                "Archive extraction failed"
            );
            ctx.unpack_actions.push(msg.clone());
            ctx.stages.push(StageLogEntry {
                name: "Unpack".into(),
                actions: std::mem::take(ctx.unpack_actions),
            });
            let stages = std::mem::take(ctx.stages);
            Ok(Some(
                fail_postproc_with_script(
                    ctx.cfg,
                    ctx.job,
                    2,
                    ctx.primary_group,
                    ctx.script_ctx,
                    ctx.faults,
                    msg,
                    stages,
                )
                .await,
            ))
        }
    }
}

pub(super) async fn apply_outer_extract_outcome(
    ctx: &mut OuterUnpackFoldCtx<'_>,
    arch_name: &str,
    arch_fmt: Option<ArchiveFormat>,
    extract_elapsed_ms: u64,
    outcome: ExtractOutcome,
) -> Result<Option<PostProcResult>> {
    apply_extract_outcome(
        ctx,
        ExtractOutcomeScope::Outer,
        Path::new(arch_name),
        arch_name,
        arch_fmt,
        extract_elapsed_ms,
        outcome,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_extract_or_cleanup_staging(
    cfg: &Config,
    arch: &Path,
    all_files: &[PathBuf],
    dest_dir: &Path,
    extract_opts: ExtractOptions,
    passwords: &[PasswordCandidate],
    unpack_staging: &Path,
    cancel: &Arc<AtomicBool>,
) -> Result<ExtractOutcome> {
    match run_extract_in_blocking(
        crate::unpack_io::Extraction::new(cfg, unpack_staging),
        arch,
        all_files,
        dest_dir,
        extract_opts,
        passwords,
        cancel,
    )
    .await
    {
        Ok(o) => Ok(o),
        Err(NzbError::Cancelled) => {
            let _ = std::fs::remove_dir_all(unpack_staging);
            Err(NzbError::Cancelled)
        }
        Err(e) => Err(e),
    }
}

pub(super) async fn extract_archive_with_rar_retry(
    arch: &Path,
    candidate_files: &mut Vec<PathBuf>,
    extract_opts: ExtractOptions,
    ctx: &mut OuterUnpackFoldCtx<'_>,
    scope: ExtractRetryScope<'_>,
) -> Result<Option<PostProcResult>> {
    if ctx.cancel.load(Ordering::Relaxed) {
        let _ = std::fs::remove_dir_all(ctx.unpack_staging);
        return Err(NzbError::Cancelled);
    }
    let dest_dir = match &scope {
        ExtractRetryScope::Outer { .. } => ctx.unpack_staging,
        ExtractRetryScope::Nested { parent_dir, .. } => *parent_dir,
    };
    let arch_fmt = detect_archive_format(arch);
    let arch_name = arch
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| arch.display().to_string());
    let is_rar = matches!(arch_fmt, Some(ArchiveFormat::Rar4 | ArchiveFormat::Rar5));
    let extract_start = Instant::now();
    let mut outcome = run_extract_or_cleanup_staging(
        ctx.cfg,
        arch,
        candidate_files,
        dest_dir,
        extract_opts,
        ctx.passwords,
        ctx.unpack_staging,
        ctx.cancel,
    )
    .await?;

    let mut scope = scope;
    if is_rar
        && matches!(
            outcome,
            ExtractOutcome::Corrupt(_) | ExtractOutcome::PartialCorrupt { .. }
        )
    {
        let rar_retry_params = match &mut scope {
            ExtractRetryScope::Outer { .. } if !*ctx.outer_rar_recovery_attempted => {
                *ctx.outer_rar_recovery_attempted = true;
                Some((
                    ctx.job.work_dir.clone(),
                    collect_rar_candidates(candidate_files),
                    "corrupt_extract_retry",
                    0usize,
                    true,
                ))
            }
            ExtractRetryScope::Nested {
                depth,
                parent_dir,
                rar_recovery_attempted_dirs,
                ..
            } if !rar_recovery_attempted_dirs.contains(*parent_dir) => {
                rar_recovery_attempted_dirs.insert(parent_dir.to_path_buf());
                let dir_files: Vec<PathBuf> = candidate_files
                    .iter()
                    .filter(|p| p.parent() == Some(*parent_dir))
                    .cloned()
                    .collect();
                Some((
                    parent_dir.to_path_buf(),
                    collect_rar_candidates(&dir_files),
                    "nested_corrupt_extract_retry",
                    *depth + 1,
                    false,
                ))
            }
            _ => None,
        };

        if let Some((recovery_dir, rar_cands, trigger, depth_num, update_status)) = rar_retry_params
        {
            tracing::info!(
                component = "unpack",
                nzo_id = %ctx.job.nzo_id,
                trigger,
                depth = depth_num,
                archive = %arch_name,
                rar_candidates = rar_cands.len(),
                "Attempting RAR .rev/RR recovery after corrupt extraction"
            );
            if update_status && ctx.job.status != JobStatus::Repairing {
                ctx.job.status = JobStatus::Repairing;
                crate::postproc::priority::stage(ctx.job.status);
                let _ = ctx.store.update_job_progress(ctx.job);
            }
            let rrep = match run_rar_recovery_in_dir(&recovery_dir, rar_cands, ctx.cancel).await {
                Ok(r) => r,
                Err(NzbError::Cancelled) => {
                    let _ = std::fs::remove_dir_all(ctx.unpack_staging);
                    return Err(NzbError::Cancelled);
                }
                Err(e) => return Err(e),
            };
            if update_status && ctx.job.status != JobStatus::Unpacking {
                ctx.job.status = JobStatus::Unpacking;
                crate::postproc::priority::stage(ctx.job.status);
                let _ = ctx.store.update_job_progress(ctx.job);
            }
            if rrep.did_repair() {
                if let ExtractOutcome::PartialCorrupt { ref report, .. } = outcome {
                    for f in &report.extracted_files {
                        let _ = std::fs::remove_file(f);
                    }
                }
                let sanitized: Vec<String> = rrep
                    .actions
                    .iter()
                    .map(|a| sanitize_error_paths_for_config(a, ctx.cfg))
                    .collect();
                ctx.unpack_actions.extend(sanitized.iter().cloned());
                match &mut scope {
                    ExtractRetryScope::Outer {
                        pending_reusable_sets,
                    } => {
                        record_rar_repaired_paths(&ctx.job.work_dir, &rrep, ctx.rar_repaired_paths);
                        if let Some((reusable, cache)) = pending_reusable_sets.as_mut() {
                            invalidate_rar_repaired_reusable_sets(
                                reusable,
                                ctx.rar_repaired_paths,
                                Some(*cache),
                            );
                        }
                        append_repair_stage_actions(ctx.stages, sanitized);
                        *candidate_files = list_non_meta_files(&ctx.job.work_dir)?;
                    }
                    ExtractRetryScope::Nested { .. } => {
                        ctx.stages.push(StageLogEntry {
                            name: "Repair".into(),
                            actions: sanitized,
                        });
                        *candidate_files = collect_files_recursive(ctx.unpack_staging)?;
                    }
                }
                outcome = run_extract_or_cleanup_staging(
                    ctx.cfg,
                    arch,
                    candidate_files,
                    dest_dir,
                    extract_opts,
                    ctx.passwords,
                    ctx.unpack_staging,
                    ctx.cancel,
                )
                .await?;
            }
        }
    }

    let outcome_scope = match scope {
        ExtractRetryScope::Outer { .. } => ExtractOutcomeScope::Outer,
        ExtractRetryScope::Nested {
            depth,
            nested_par2_cache,
            unpacked_round,
            used_direct_unpack,
            verified_ok,
            ..
        } => ExtractOutcomeScope::Nested {
            depth,
            nested_par2_cache,
            unpacked_round,
            used_direct_unpack,
            verified_ok,
        },
    };

    let extract_elapsed_ms = extract_start.elapsed().as_millis() as u64;
    apply_extract_outcome(
        ctx,
        outcome_scope,
        arch,
        &arch_name,
        arch_fmt,
        extract_elapsed_ms,
        outcome,
    )
    .await
}
