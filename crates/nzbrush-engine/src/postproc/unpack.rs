use super::archive_ops::{
    collect_rar_candidates, find_archive_entrypoints_for_job,
    find_archive_entrypoints_with_passwords, needs_pre_unpack_rar_recovery,
    needs_pre_unpack_rar_recovery_excluding, record_extract_password_meta, run_extract_in_blocking,
    run_nested_par2_verify_and_repair, run_rar_recovery_in_dir, NestedPar2Outcome,
};
use super::du_reuse::{
    apply_nested_par2_mutations, evaluate_direct_unpack_reuse_for_job_with_sets,
    invalidate_rar_repaired_reusable_sets, try_prepare_target_fs_unpack_staging,
    DirectUnpackReusableSet, DirectUnpackReuseDecision, PartialReuseSlotsGuard,
};
use super::fs_ops::{
    extract_braced_password_after_cat_prefix, insert_normalized_path, list_non_meta_files,
    path_matches_path_set, paths_refer_to_same_file, sanitize_error_paths_for_config,
    StagingDirGuard,
};
use super::par2_helpers::{append_repair_stage_actions, record_rar_repaired_paths};
use super::publish::{maybe_run_pp_script, persist_postproc_checkpoint};
use super::PostProcResult;
use crate::fault::FaultInjector;
use crate::scripts::PostProcScriptContext;
use nzbrush_core::archive::{
    detect_archive_format, parse_7z_volume_path, parse_rar_volume_name,
    prescan_archive_par2_indices, register_unpack_par2_cache, resolve_password_candidates,
    ArchiveFormat, ExtractOptions, ExtractOutcome, ExtractReport, PasswordCandidate,
    ScopedUnpackPar2CacheGuard,
};
use nzbrush_core::config::{Config, EncryptedArchivePolicy, PostProcessLevel};
use nzbrush_core::error::{NzbError, Result};
use nzbrush_core::par2::{NestedPar2Cache, Par2RepairReport, Par2VerifyReport};
use nzbrush_core::sorting::collect_files_recursive;
use nzbrush_core::state::{JobRecord, JobStatus, StageLogEntry, StateStore};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

#[path = "parallel_unpack.rs"]
mod parallel_unpack;

/// Summarize password candidate sources WITHOUT ever logging plaintext passwords.
fn summarize_password_sources(passwords: &[PasswordCandidate]) -> String {
    if passwords.is_empty() {
        return "none".to_string();
    }
    let mut out: Vec<String> = Vec::new();
    let mut pw_file_count = 0usize;
    for cand in passwords {
        if cand.source.starts_with("password_file:") {
            pw_file_count += 1;
        } else if !out.iter().any(|s| s == &cand.source) {
            out.push(cand.source.clone());
        }
    }
    if pw_file_count > 0 {
        out.push(format!("password_file({pw_file_count})"));
    }
    out.join(",")
}

/// Load all NZB `<meta type="password">` and `<meta type="retry_password*">` values for `job`,
/// checking the stored NZB XML in SQLite first and falling back to `__nzbrush_job.nzb` in
/// `job.work_dir`.
pub(crate) fn load_job_nzb_meta_passwords(store: &StateStore, job: &JobRecord) -> Vec<String> {
    if let Ok(Some(xml)) = store.get_job_nzb_xml(&job.nzo_id) {
        let pws = nzbrush_core::nzb::extract_nzb_meta_passwords(&xml);
        if !pws.is_empty() {
            return pws;
        }
    }
    if let Ok(xml) = std::fs::read_to_string(job.work_dir.join("__nzbrush_job.nzb")) {
        return nzbrush_core::nzb::extract_nzb_meta_passwords(&xml);
    }
    Vec::new()
}

/// Insert supplemental retry NZB `<meta type="retry_password*">` candidates immediately before
/// any `password_file:*` candidates (or at the end if none exist), assigning unique 1-based
/// `nzb_meta:retry:<idx>` tags and deduplicating against higher-priority candidates.
pub(crate) fn append_extra_nzb_meta_passwords(
    candidates: &mut Vec<PasswordCandidate>,
    extra_pws: &[String],
) {
    let insert_at = candidates
        .iter()
        .position(|c| c.source.starts_with("password_file:"))
        .unwrap_or(candidates.len());
    let mut to_insert: Vec<PasswordCandidate> = Vec::new();
    let mut retry_idx = 0usize;
    for raw in extra_pws {
        if raw.is_empty() {
            continue;
        }
        let next_idx = retry_idx + 1;
        let mut added_for_entry = false;
        let already_higher = |val: &str, cands: &[PasswordCandidate], ins: &[PasswordCandidate]| {
            cands[..insert_at].iter().any(|c| c.value == val) || ins.iter().any(|c| c.value == val)
        };
        if !already_higher(raw, candidates, &to_insert) {
            to_insert.push(PasswordCandidate {
                source: format!("nzb_meta:retry:{next_idx}"),
                value: raw.clone(),
            });
            added_for_entry = true;
        }
        let trimmed = raw.trim();
        if trimmed != raw && !trimmed.is_empty() && !already_higher(trimmed, candidates, &to_insert)
        {
            to_insert.push(PasswordCandidate {
                source: format!("nzb_meta:retry:{next_idx}:trimmed"),
                value: trimmed.to_string(),
            });
            added_for_entry = true;
        }
        if added_for_entry {
            retry_idx = next_idx;
        }
    }
    if to_insert.is_empty() {
        return;
    }
    let mut idx = insert_at;
    while idx < candidates.len() {
        if to_insert.iter().any(|n| n.value == candidates[idx].value) {
            candidates.remove(idx);
        } else {
            idx += 1;
        }
    }
    candidates.splice(insert_at..insert_at, to_insert);
}

fn archive_format_label(fmt: Option<ArchiveFormat>) -> &'static str {
    match fmt {
        Some(ArchiveFormat::Rar4) => "RAR4",
        Some(ArchiveFormat::Rar5) => "RAR5",
        Some(ArchiveFormat::SevenZ) => "7Z",
        Some(ArchiveFormat::Zip) => "ZIP",
        Some(ArchiveFormat::Tar) => "TAR",
        Some(ArchiveFormat::TarGz) => "TAR.GZ",
        Some(ArchiveFormat::TarBz2) => "TAR.BZ2",
        None => "UNKNOWN",
    }
}

fn summarize_archive_sets(entrypoints: &[PathBuf], all_files: &[PathBuf]) -> String {
    const LIMIT: usize = 15;
    let mut parts: Vec<String> = Vec::with_capacity(entrypoints.len().min(LIMIT) + 1);
    for ep in entrypoints.iter().take(LIMIT) {
        let fmt = detect_archive_format(ep);
        let fmt_label = archive_format_label(fmt);
        let fname = ep
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| ep.display().to_string());
        let (vols, bytes) = match fmt {
            Some(ArchiveFormat::Rar4 | ArchiveFormat::Rar5) => {
                if let Some(first) = parse_rar_volume_name(&fname) {
                    let parent = ep.parent();
                    let mut count = 0usize;
                    let mut total_b = 0u64;
                    for f in all_files {
                        if f.parent() != parent {
                            continue;
                        }
                        let cname = f
                            .file_name()
                            .map(|s| s.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        if let Some(cand) = parse_rar_volume_name(&cname) {
                            if cand.scheme == first.scheme
                                && cand.stem.eq_ignore_ascii_case(first.stem)
                            {
                                count += 1;
                                total_b = total_b.saturating_add(
                                    std::fs::metadata(f).map(|m| m.len()).unwrap_or(0),
                                );
                            }
                        }
                    }
                    if count > 0 {
                        (count, total_b)
                    } else {
                        (1, std::fs::metadata(ep).map(|m| m.len()).unwrap_or(0))
                    }
                } else {
                    (1, std::fs::metadata(ep).map(|m| m.len()).unwrap_or(0))
                }
            }
            Some(ArchiveFormat::SevenZ) => {
                if let Some(first) = parse_7z_volume_path(ep) {
                    let parent = ep.parent();
                    let mut count = 0usize;
                    let mut total_b = 0u64;
                    for f in all_files {
                        if f.parent() != parent {
                            continue;
                        }
                        if let Some(cand) = parse_7z_volume_path(f) {
                            if cand.stem.eq_ignore_ascii_case(first.stem) {
                                count += 1;
                                total_b = total_b.saturating_add(
                                    std::fs::metadata(f).map(|m| m.len()).unwrap_or(0),
                                );
                            }
                        }
                    }
                    if count > 0 {
                        (count, total_b)
                    } else {
                        (1, std::fs::metadata(ep).map(|m| m.len()).unwrap_or(0))
                    }
                } else {
                    (1, std::fs::metadata(ep).map(|m| m.len()).unwrap_or(0))
                }
            }
            _ => (1, std::fs::metadata(ep).map(|m| m.len()).unwrap_or(0)),
        };
        parts.push(format!("{fmt_label}:{fname}(vols={vols},bytes={bytes})"));
    }
    if entrypoints.len() > LIMIT {
        parts.push(format!("(+{} more)", entrypoints.len() - LIMIT));
    }
    format!("[{}]", parts.join(", "))
}

pub(super) struct UnpackStageOutput {
    pub(super) unpack_staging: PathBuf,
    pub(super) unpack_on_target_fs: bool,
    pub(super) remote_staging_guard: StagingDirGuard,
    pub(super) used_direct_unpack: bool,
    pub(super) archive_source_files: HashSet<PathBuf>,
    pub(super) expected_extracted_files: Vec<PathBuf>,
    pub(super) extracted_any: bool,
}

pub(super) enum UnpackStageOutcome {
    Continue(UnpackStageOutput),
    Finish(PostProcResult),
}

struct OuterUnpackFoldCtx<'a> {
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

async fn apply_outer_extract_outcome(
    ctx: &mut OuterUnpackFoldCtx<'_>,
    arch_name: &str,
    arch_fmt: Option<ArchiveFormat>,
    extract_elapsed_ms: u64,
    outcome: ExtractOutcome,
) -> Result<Option<PostProcResult>> {
    let arch_fmt_label = archive_format_label(arch_fmt);
    match outcome {
        ExtractOutcome::Success(rep) => {
            for ef in &rep.extracted_files {
                if !ef.is_file() {
                    return Err(NzbError::Storage(format!(
                        "Extracted file disappeared during unpack: {}",
                        ef.file_name()
                            .map(|s| s.to_string_lossy().into_owned())
                            .unwrap_or_else(|| "unknown".into())
                    )));
                }
            }
            *ctx.extracted_any = true;
            ctx.expected_extracted_files
                .extend(rep.extracted_files.iter().cloned());
            record_extract_password_meta(
                &rep,
                ctx.passwords,
                ctx.job.password.as_deref(),
                ctx.script_ctx,
            );
            for src in &rep.source_volumes {
                ctx.archive_source_files.insert(src.clone());
            }
            let extracted_bytes: u64 = rep
                .extracted_files
                .iter()
                .filter_map(|p| std::fs::metadata(p).ok().map(|m| m.len()))
                .sum();
            let nested_archives =
                find_archive_entrypoints_with_passwords(&rep.extracted_files, ctx.passwords).len();
            tracing::info!(
                component = "unpack",
                nzo_id = %ctx.job.nzo_id,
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
            ctx.unpack_actions.push(format!(
                "Unpacked {:?}: {} file(s) (pw_source={:?})",
                rep.format,
                rep.extracted_files.len(),
                rep.used_password_source
            ));
            if rep.collision_renames > 0 {
                ctx.unpack_actions.push(format!(
                    "Renamed {} colliding archive member(s)",
                    rep.collision_renames
                ));
            }
            Ok(None)
        }
        ExtractOutcome::PartialCorrupt { report, reason } => {
            for ef in &report.extracted_files {
                if !ef.is_file() {
                    return Err(NzbError::Storage(format!(
                        "Extracted file disappeared during partial unpack: {}",
                        ef.file_name()
                            .map(|s| s.to_string_lossy().into_owned())
                            .unwrap_or_else(|| "unknown".into())
                    )));
                }
            }
            *ctx.extracted_any = true;
            ctx.expected_extracted_files
                .extend(report.extracted_files.iter().cloned());
            record_extract_password_meta(
                &report,
                ctx.passwords,
                ctx.job.password.as_deref(),
                ctx.script_ctx,
            );
            for src in &report.source_volumes {
                ctx.archive_source_files.insert(src.clone());
            }
            for cf in &report.corrupt_files {
                ctx.broken_output_files.insert(cf.clone());
            }
            let clean_reason = sanitize_error_paths_for_config(&reason, ctx.cfg);
            tracing::warn!(
                component = "unpack",
                nzo_id = %ctx.job.nzo_id,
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
            let warn_msg = format!(
                "Unpack partial (keep_broken): {clean_reason}; retained {} file(s) ({} marked broken)",
                report.extracted_files.len(),
                report.corrupt_files.len()
            );
            ctx.partial_broken_reasons.push(clean_reason);
            *ctx.partial_broken_pp_status |= 2;
            ctx.unpack_actions.push(warn_msg.clone());
            if report.collision_renames > 0 {
                ctx.unpack_actions.push(format!(
                    "Renamed {} colliding archive member(s)",
                    report.collision_renames
                ));
            }
            let _ = ctx.store.record_warning("WARNING", &warn_msg);
            Ok(None)
        }
        ExtractOutcome::WrongPassword { .. } => {
            let _ = std::fs::remove_dir_all(ctx.unpack_staging);
            ctx.script_ctx.encrypted = true;
            tracing::warn!(
                component = "unpack",
                nzo_id = %ctx.job.nzo_id,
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
            let msg = if ctx.passwords.is_empty() {
                "Unpacking failed, archive requires a password".to_string()
            } else {
                let sources: Vec<&str> = ctx.passwords.iter().map(|c| c.source.as_str()).collect();
                format!(
                    "Unpacking failed: decryption or integrity check failed (tried password sources: {})",
                    sources.join(", ")
                )
            };
            ctx.unpack_actions.push(msg.clone());
            ctx.stages.push(StageLogEntry {
                name: "Unpack".into(),
                actions: std::mem::take(ctx.unpack_actions),
            });
            match ctx.cfg.pause_on_pwrar {
                EncryptedArchivePolicy::Pause => Ok(Some(PostProcResult::Paused {
                    reason: msg,
                    stages: std::mem::take(ctx.stages),
                })),
                EncryptedArchivePolicy::Abort | EncryptedArchivePolicy::Ignore => {
                    ctx.job.fail_message = msg.clone();
                    let script_log = maybe_run_pp_script(
                        ctx.cfg,
                        ctx.job,
                        &ctx.job.work_dir,
                        2,
                        false,
                        &[],
                        ctx.primary_group,
                        ctx.script_ctx,
                        ctx.faults,
                    )
                    .await;
                    Ok(Some(PostProcResult::Failed {
                        reason: msg,
                        stages: std::mem::take(ctx.stages),
                        script_log,
                    }))
                }
            }
        }
        ExtractOutcome::Corrupt(err) => {
            let _ = std::fs::remove_dir_all(ctx.unpack_staging);
            let msg = sanitize_error_paths_for_config(&format!("Unpack failed: {err}"), ctx.cfg);
            tracing::error!(
                component = "unpack",
                nzo_id = %ctx.job.nzo_id,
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
            ctx.job.fail_message = msg.clone();
            let script_log = maybe_run_pp_script(
                ctx.cfg,
                ctx.job,
                &ctx.job.work_dir,
                2,
                false,
                &[],
                ctx.primary_group,
                ctx.script_ctx,
                ctx.faults,
            )
            .await;
            Ok(Some(PostProcResult::Failed {
                reason: msg,
                stages: std::mem::take(ctx.stages),
                script_log,
            }))
        }
    }
}

async fn extract_single_outer_archive_with_rar_retry(
    arch: &Path,
    work_files: &mut Vec<PathBuf>,
    extract_opts: ExtractOptions,
    ctx: &mut OuterUnpackFoldCtx<'_>,
    mut pending_reusable_sets: Option<(
        &mut Vec<DirectUnpackReusableSet>,
        &Arc<Mutex<NestedPar2Cache>>,
    )>,
) -> Result<Option<PostProcResult>> {
    if ctx.cancel.load(Ordering::Relaxed) {
        let _ = std::fs::remove_dir_all(ctx.unpack_staging);
        return Err(NzbError::Cancelled);
    }
    let arch_fmt = detect_archive_format(arch);
    let arch_name = arch
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| arch.display().to_string());
    let is_rar = matches!(arch_fmt, Some(ArchiveFormat::Rar4 | ArchiveFormat::Rar5));
    let extract_start = Instant::now();
    let mut outcome = match run_extract_in_blocking(
        arch,
        work_files,
        ctx.unpack_staging,
        extract_opts,
        ctx.passwords,
        ctx.cancel,
    )
    .await
    {
        Ok(o) => o,
        Err(NzbError::Cancelled) => {
            let _ = std::fs::remove_dir_all(ctx.unpack_staging);
            return Err(NzbError::Cancelled);
        }
        Err(e) => return Err(e),
    };

    if is_rar
        && !*ctx.outer_rar_recovery_attempted
        && matches!(
            outcome,
            ExtractOutcome::Corrupt(_) | ExtractOutcome::PartialCorrupt { .. }
        )
    {
        *ctx.outer_rar_recovery_attempted = true;
        let rar_cands = collect_rar_candidates(work_files);
        tracing::info!(
            component = "unpack",
            nzo_id = %ctx.job.nzo_id,
            trigger = "corrupt_extract_retry",
            archive = %arch_name,
            rar_candidates = rar_cands.len(),
            "Attempting RAR .rev/RR recovery after corrupt extraction"
        );
        if ctx.job.status != JobStatus::Repairing {
            ctx.job.status = JobStatus::Repairing;
            let _ = ctx.store.update_job_progress(ctx.job);
        }
        let rrep = match run_rar_recovery_in_dir(&ctx.job.work_dir, rar_cands, ctx.cancel).await {
            Ok(r) => r,
            Err(NzbError::Cancelled) => {
                let _ = std::fs::remove_dir_all(ctx.unpack_staging);
                return Err(NzbError::Cancelled);
            }
            Err(e) => return Err(e),
        };
        if ctx.job.status != JobStatus::Unpacking {
            ctx.job.status = JobStatus::Unpacking;
            let _ = ctx.store.update_job_progress(ctx.job);
        }
        if rrep.did_repair() {
            record_rar_repaired_paths(&ctx.job.work_dir, &rrep, ctx.rar_repaired_paths);
            if let Some((ref mut reusable, cache)) = pending_reusable_sets {
                invalidate_rar_repaired_reusable_sets(
                    reusable,
                    ctx.rar_repaired_paths,
                    Some(cache),
                );
            }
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
            append_repair_stage_actions(ctx.stages, sanitized);
            *work_files = list_non_meta_files(&ctx.job.work_dir)?;
            outcome = match run_extract_in_blocking(
                arch,
                work_files,
                ctx.unpack_staging,
                extract_opts,
                ctx.passwords,
                ctx.cancel,
            )
            .await
            {
                Ok(o) => o,
                Err(NzbError::Cancelled) => {
                    let _ = std::fs::remove_dir_all(ctx.unpack_staging);
                    return Err(NzbError::Cancelled);
                }
                Err(e) => return Err(e),
            };
        }
    }

    let extract_elapsed_ms = extract_start.elapsed().as_millis() as u64;
    apply_outer_extract_outcome(ctx, &arch_name, arch_fmt, extract_elapsed_ms, outcome).await
}

async fn unpack_outer_archives_sequential(
    first_archives: &[PathBuf],
    work_files: &mut Vec<PathBuf>,
    ctx: &mut OuterUnpackFoldCtx<'_>,
) -> Result<Option<PostProcResult>> {
    let extract_opts = ExtractOptions {
        flat: ctx.cfg.flat_unpack,
        keep_broken: ctx.cfg.keep_broken_archives,
    };
    for arch in first_archives {
        if let Some(finish) =
            extract_single_outer_archive_with_rar_retry(arch, work_files, extract_opts, ctx, None)
                .await?
        {
            return Ok(Some(finish));
        }
    }
    Ok(None)
}

async fn unpack_outer_archives_with_partial_reuse(
    first_archives: &[PathBuf],
    work_files: &mut Vec<PathBuf>,
    reusable_sets: &mut Vec<DirectUnpackReusableSet>,
    nested_par2_cache: &Arc<Mutex<NestedPar2Cache>>,
    used_direct_unpack: &mut bool,
    ctx: &mut OuterUnpackFoldCtx<'_>,
) -> Result<Option<PostProcResult>> {
    let extract_opts = ExtractOptions {
        flat: ctx.cfg.flat_unpack,
        keep_broken: ctx.cfg.keep_broken_archives,
    };
    for arch in first_archives {
        if ctx.cancel.load(Ordering::Relaxed) {
            let _ = std::fs::remove_dir_all(ctx.unpack_staging);
            return Err(NzbError::Cancelled);
        }
        let reused_pos = reusable_sets.iter().position(|rs| {
            rs.entrypoint == *arch || paths_refer_to_same_file(&rs.entrypoint, arch)
        });
        if let Some(pos) = reused_pos {
            let rs = reusable_sets.remove(pos);
            let arch_name = arch
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| arch.display().to_string());
            let mut rep = ExtractReport {
                format: rs.format,
                extracted_files: rs.extracted_files,
                corrupt_files: Vec::new(),
                collision_renames: rs.collision_renames,
                source_volumes: rs.remapped_sources,
                used_password_source: rs.used_password_source,
                encrypted: rs.encrypted,
                direct_unpack_multiset: None,
                nested_par2_cache: Some(Arc::clone(nested_par2_cache)),
            };
            rep.relocate_from_slot_dir_with_desired(
                &rs.slot_dir,
                ctx.unpack_staging,
                &rs.desired_targets,
            )?;
            if rs.slot_dir.exists() {
                let _ = std::fs::remove_dir_all(&rs.slot_dir);
            }
            nested_par2_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .register_existing_par2_files_in_dir(ctx.unpack_staging);
            *used_direct_unpack = true;
            *ctx.extracted_any = true;
            ctx.expected_extracted_files
                .extend(rep.extracted_files.iter().cloned());
            record_extract_password_meta(
                &rep,
                ctx.passwords,
                ctx.job.password.as_deref(),
                ctx.script_ctx,
            );
            for src in &rep.source_volumes {
                insert_normalized_path(ctx.archive_source_files, src.clone());
            }
            let extracted_bytes: u64 = rep
                .extracted_files
                .iter()
                .filter_map(|p| std::fs::metadata(p).ok().map(|m| m.len()))
                .sum();
            let nested_archives =
                find_archive_entrypoints_with_passwords(&rep.extracted_files, ctx.passwords).len();
            tracing::info!(
                component = "unpack",
                nzo_id = %ctx.job.nzo_id,
                direct_unpack = "partial_set_reused",
                renamed_volumes = rs.renamed_volumes,
                archive = %arch_name,
                format = archive_format_label(Some(rep.format)),
                volumes = rep.source_volumes.len(),
                extracted_files = rep.extracted_files.len(),
                extracted_bytes,
                nested_archives,
                collision_renames = rep.collision_renames,
                encrypted = rep.encrypted,
                password_source = %rep.used_password_source.as_deref().unwrap_or("none"),
                "Reused Direct Unpack output for archive set"
            );
            if rs.renamed_volumes > 0 {
                ctx.unpack_actions.push(format!(
                    "Direct Unpack reused for {arch_name}: {} file(s) (after {} zero-copy PAR2 rename(s))",
                    rep.extracted_files.len(),
                    rs.renamed_volumes
                ));
            } else {
                ctx.unpack_actions.push(format!(
                    "Direct Unpack reused for {arch_name}: {} file(s)",
                    rep.extracted_files.len()
                ));
            }
            if rep.collision_renames > 0 {
                ctx.unpack_actions.push(format!(
                    "Renamed {} colliding archive member(s)",
                    rep.collision_renames
                ));
            }
            continue;
        }

        if let Some(finish) = extract_single_outer_archive_with_rar_retry(
            arch,
            work_files,
            extract_opts,
            ctx,
            Some((reusable_sets, nested_par2_cache)),
        )
        .await?
        {
            return Ok(Some(finish));
        }
    }
    Ok(None)
}

#[allow(clippy::too_many_arguments)]
async fn prescan_archives_into_nested_par2_cache(
    archives: &[PathBuf],
    all_files: &[PathBuf],
    default_dest_dir: &Path,
    use_archive_parent_as_dest: bool,
    flat: bool,
    passwords: &[PasswordCandidate],
    nested_par2_cache: &Arc<Mutex<NestedPar2Cache>>,
    unpack_staging: &Path,
    cancel: &Arc<AtomicBool>,
) -> Result<()> {
    if cancel.load(Ordering::Relaxed) {
        return Err(NzbError::Cancelled);
    }
    let archives_c = archives.to_vec();
    let all_files_c = all_files.to_vec();
    let default_dest_c = default_dest_dir.to_path_buf();
    let passwords_c = passwords.to_vec();
    let cache_c = Arc::clone(nested_par2_cache);
    let staging_c = unpack_staging.to_path_buf();
    let cancel_c = Arc::clone(cancel);
    let span = tracing::Span::current();
    tokio::task::spawn_blocking(move || {
        let _enter = span.enter();
        let mut cache = cache_c.lock().unwrap_or_else(|e| e.into_inner());
        cache.register_existing_par2_files_in_dir(&staging_c);
        for arch in &archives_c {
            if cancel_c.load(Ordering::Relaxed) {
                return Err(NzbError::Cancelled);
            }
            let dest = if use_archive_parent_as_dest {
                arch.parent().unwrap_or(&default_dest_c)
            } else {
                default_dest_c.as_path()
            };
            prescan_archive_par2_indices(
                arch,
                &all_files_c,
                dest,
                flat,
                &passwords_c,
                &mut cache,
                Some(&cancel_c),
            );
        }
        Ok(())
    })
    .await
    .map_err(|je| NzbError::Archive(format!("Nested PAR2 pre-scan worker panicked: {je}")))?
}

#[allow(clippy::too_many_arguments)]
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

    if !skip_unpack && job.pp_level.as_i32() >= PostProcessLevel::Unpack.as_i32() {
        if job.status != JobStatus::Unpacking {
            job.status = JobStatus::Unpacking;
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
        let name_pw = extract_braced_password_after_cat_prefix(&job.name).or_else(|| {
            job.source
                .original_filename
                .as_deref()
                .and_then(extract_braced_password_after_cat_prefix)
        });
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

        // Reuse Direct Unpack results when no byte-level repair occurred on a set (including pure
        // zero-copy PAR2 atomic renames and selective per-set PartialReuse across multi-set jobs).
        let mut partial_reuse_sets: Vec<DirectUnpackReusableSet> = Vec::new();
        if let Some(mut du_rep) = direct_unpack_report {
            _unpack_cache_guard = Some(register_unpack_par2_cache(
                &unpack_staging,
                Arc::clone(&nested_par2_cache),
            ));
            match evaluate_direct_unpack_reuse_for_job_with_sets(
                &job.work_dir,
                &unpack_staging,
                &mut du_rep,
                par2_repair_reports,
                had_rar_repair,
                rar_repaired_paths,
                *partial_broken_pp_status,
                &passwords,
                Some(&job.name),
            )? {
                DirectUnpackReuseDecision::Reuse {
                    remapped_sources,
                    renamed_volumes,
                } => {
                    used_direct_unpack = true;
                    extracted_any = true;
                    if !had_du_par2_cache {
                        nested_par2_cache
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .register_existing_par2_files_in_dir(&unpack_staging);
                    }
                    expected_extracted_files.extend(du_rep.extracted_files.iter().cloned());
                    record_extract_password_meta(
                        &du_rep,
                        &passwords,
                        job.password.as_deref(),
                        script_ctx,
                    );
                    for src in remapped_sources {
                        insert_normalized_path(&mut archive_source_files, src);
                    }
                    let du_extracted_bytes: u64 = du_rep
                        .extracted_files
                        .iter()
                        .filter_map(|p| std::fs::metadata(p).ok().map(|m| m.len()))
                        .sum();
                    let du_nested_archives = find_archive_entrypoints_with_passwords(
                        &du_rep.extracted_files,
                        &passwords,
                    )
                    .len();
                    let direct_unpack_mode = if renamed_volumes > 0 {
                        "reused_after_zero_copy_rename"
                    } else {
                        "reused"
                    };
                    tracing::info!(
                        component = "unpack",
                        nzo_id = %job.nzo_id,
                        direct_unpack = direct_unpack_mode,
                        renamed_volumes,
                        format = archive_format_label(Some(du_rep.format)),
                        volumes = du_rep.source_volumes.len(),
                        extracted_files = du_rep.extracted_files.len(),
                        extracted_bytes = du_extracted_bytes,
                        nested_archives = du_nested_archives,
                        collision_renames = du_rep.collision_renames,
                        encrypted = du_rep.encrypted,
                        password_source = %du_rep.used_password_source.as_deref().unwrap_or("none"),
                        "Reused Direct Unpack output"
                    );
                    if renamed_volumes > 0 {
                        unpack_actions.push(format!(
                            "Direct Unpack completed ({} file(s) extracted; reused after {} zero-copy PAR2 rename(s))",
                            du_rep.extracted_files.len(),
                            renamed_volumes
                        ));
                    } else {
                        unpack_actions.push(format!(
                            "Direct Unpack completed ({} file(s) extracted)",
                            du_rep.extracted_files.len()
                        ));
                    }
                    if du_rep.collision_renames > 0 {
                        unpack_actions.push(format!(
                            "Renamed {} colliding archive member(s)",
                            du_rep.collision_renames
                        ));
                    }
                }
                DirectUnpackReuseDecision::PartialReuse {
                    reusable_sets,
                    invalidated_sets,
                } => {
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
                find_archive_entrypoints_for_job(&work_files, &passwords, Some(&job.name));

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
            if !*outer_rar_recovery_attempted && needs_pre_rar_rec {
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
                        find_archive_entrypoints_for_job(&work_files, &passwords, Some(&job.name));
                }
                if job.status != JobStatus::Unpacking {
                    job.status = JobStatus::Unpacking;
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
                if !archives_to_prescan.is_empty() {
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
        let mut processed_inner_par2_sets: HashSet<(PathBuf, [u8; 16])> = HashSet::new();
        if extracted_any && unpack_staging.exists() {
            match run_nested_par2_verify_and_repair(
                cfg,
                store,
                job,
                &unpack_staging,
                &nested_par2_cache,
                &mut processed_inner_par2_sets,
                par2_verify_reports,
                par2_repair_reports,
                stages,
                partial_broken_reasons,
                partial_broken_pp_status,
                broken_output_files,
                cancel,
            )
            .await
            {
                Ok(NestedPar2Outcome::Ok(mutations)) => {
                    apply_nested_par2_mutations(&mut expected_extracted_files, mutations);
                }
                Ok(NestedPar2Outcome::Failed(msg)) => {
                    let _ = std::fs::remove_dir_all(&unpack_staging);
                    if !unpack_actions.is_empty() {
                        stages.push(StageLogEntry {
                            name: "Unpack".into(),
                            actions: unpack_actions,
                        });
                    }
                    job.fail_message = msg.clone();
                    let script_log = maybe_run_pp_script(
                        cfg,
                        job,
                        &job.work_dir,
                        1,
                        false,
                        &[],
                        primary_group,
                        script_ctx,
                        faults,
                    )
                    .await;
                    return Ok(UnpackStageOutcome::Finish(PostProcResult::Failed {
                        reason: msg,
                        stages: std::mem::take(stages),
                        script_log,
                    }));
                }
                Err(NzbError::Cancelled) => {
                    let _ = std::fs::remove_dir_all(&unpack_staging);
                    return Err(NzbError::Cancelled);
                }
                Err(e) => return Err(e),
            }
        }

        // Recursive unpack of nested archives inside `_UNPACK_`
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
                    if rar_recovery_attempted_dirs.contains(&ndir) {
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
                    find_archive_entrypoints_with_passwords(&inner_files, &passwords)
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
                let mut unpacked_round = false;
                for arch in nested {
                    if cancel.load(Ordering::Relaxed) {
                        let _ = std::fs::remove_dir_all(&unpack_staging);
                        return Err(NzbError::Cancelled);
                    }
                    let parent = arch.parent().unwrap_or(&unpack_staging).to_path_buf();
                    let arch_fmt = detect_archive_format(&arch);
                    let arch_fmt_label = archive_format_label(arch_fmt);
                    let arch_name = arch
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_else(|| arch.display().to_string());
                    let is_rar =
                        matches!(arch_fmt, Some(ArchiveFormat::Rar4 | ArchiveFormat::Rar5));
                    let extract_opts = ExtractOptions {
                        flat: cfg.flat_unpack,
                        keep_broken: cfg.keep_broken_archives,
                    };
                    let extract_start = Instant::now();
                    let mut outcome = match run_extract_in_blocking(
                        &arch,
                        &inner_files,
                        &parent,
                        extract_opts,
                        &passwords,
                        cancel,
                    )
                    .await
                    {
                        Ok(o) => o,
                        Err(NzbError::Cancelled) => {
                            let _ = std::fs::remove_dir_all(&unpack_staging);
                            return Err(NzbError::Cancelled);
                        }
                        Err(e) => return Err(e),
                    };

                    if is_rar
                        && !rar_recovery_attempted_dirs.contains(&parent)
                        && matches!(
                            outcome,
                            ExtractOutcome::Corrupt(_) | ExtractOutcome::PartialCorrupt { .. }
                        )
                    {
                        rar_recovery_attempted_dirs.insert(parent.clone());
                        let dir_files: Vec<PathBuf> = inner_files
                            .iter()
                            .filter(|p| p.parent() == Some(parent.as_path()))
                            .cloned()
                            .collect();
                        let rar_cands = collect_rar_candidates(&dir_files);
                        tracing::info!(
                            component = "unpack",
                            nzo_id = %job.nzo_id,
                            trigger = "nested_corrupt_extract_retry",
                            depth = depth + 1,
                            archive = %arch_name,
                            rar_candidates = rar_cands.len(),
                            "Attempting nested RAR .rev/RR recovery after corrupt extraction"
                        );
                        let rrep = match run_rar_recovery_in_dir(&parent, rar_cands, cancel).await {
                            Ok(r) => r,
                            Err(NzbError::Cancelled) => {
                                let _ = std::fs::remove_dir_all(&unpack_staging);
                                return Err(NzbError::Cancelled);
                            }
                            Err(e) => return Err(e),
                        };
                        if rrep.did_repair() {
                            if let ExtractOutcome::PartialCorrupt { ref report, .. } = outcome {
                                for f in &report.extracted_files {
                                    let _ = std::fs::remove_file(f);
                                }
                            }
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
                            inner_files = collect_files_recursive(&unpack_staging)?;
                            outcome = match run_extract_in_blocking(
                                &arch,
                                &inner_files,
                                &parent,
                                extract_opts,
                                &passwords,
                                cancel,
                            )
                            .await
                            {
                                Ok(o) => o,
                                Err(NzbError::Cancelled) => {
                                    let _ = std::fs::remove_dir_all(&unpack_staging);
                                    return Err(NzbError::Cancelled);
                                }
                                Err(e) => return Err(e),
                            };
                        }
                    }

                    let extract_elapsed_ms = extract_start.elapsed().as_millis() as u64;
                    match outcome {
                        ExtractOutcome::Success(rep) => {
                            for ef in &rep.extracted_files {
                                if !ef.is_file() {
                                    return Err(NzbError::Storage(format!(
                                        "Nested extracted file disappeared during unpack: {}",
                                        ef.file_name()
                                            .map(|s| s.to_string_lossy().into_owned())
                                            .unwrap_or_else(|| "unknown".into())
                                    )));
                                }
                            }
                            unpacked_round = true;
                            let mut removed_inner_sources: HashSet<PathBuf> = HashSet::new();
                            for src in &rep.source_volumes {
                                insert_normalized_path(&mut removed_inner_sources, src.clone());
                            }
                            expected_extracted_files
                                .retain(|p| !path_matches_path_set(&removed_inner_sources, p));
                            {
                                let mut cache_guard =
                                    nested_par2_cache.lock().unwrap_or_else(|e| e.into_inner());
                                for src in &rep.source_volumes {
                                    let _ = std::fs::remove_file(src);
                                    cache_guard.invalidate_path(src);
                                }
                            }
                            expected_extracted_files.extend(rep.extracted_files.iter().cloned());
                            let extracted_bytes: u64 = rep
                                .extracted_files
                                .iter()
                                .filter_map(|p| std::fs::metadata(p).ok().map(|m| m.len()))
                                .sum();
                            let nested_archives = find_archive_entrypoints_with_passwords(
                                &rep.extracted_files,
                                &passwords,
                            )
                            .len();
                            tracing::info!(
                                component = "unpack",
                                nzo_id = %job.nzo_id,
                                depth = depth + 1,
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
                                "Nested archive extracted"
                            );
                            unpack_actions.push(format!(
                                "Recursive unpack depth {}: {} file(s)",
                                depth + 1,
                                rep.extracted_files.len()
                            ));
                            if rep.collision_renames > 0 {
                                unpack_actions.push(format!(
                                    "Renamed {} colliding archive member(s)",
                                    rep.collision_renames
                                ));
                            }
                        }
                        ExtractOutcome::PartialCorrupt { report, reason } => {
                            for ef in &report.extracted_files {
                                if !ef.is_file() {
                                    return Err(NzbError::Storage(format!(
                                        "Nested extracted file disappeared during partial unpack: {}",
                                        ef.file_name()
                                            .map(|s| s.to_string_lossy().into_owned())
                                            .unwrap_or_else(|| "unknown".into())
                                    )));
                                }
                            }
                            unpacked_round = true;
                            let mut removed_inner_sources: HashSet<PathBuf> = HashSet::new();
                            for src in &report.source_volumes {
                                insert_normalized_path(&mut removed_inner_sources, src.clone());
                            }
                            expected_extracted_files
                                .retain(|p| !path_matches_path_set(&removed_inner_sources, p));
                            {
                                let mut cache_guard =
                                    nested_par2_cache.lock().unwrap_or_else(|e| e.into_inner());
                                for src in &report.source_volumes {
                                    let _ = std::fs::remove_file(src);
                                    cache_guard.invalidate_path(src);
                                }
                            }
                            expected_extracted_files.extend(report.extracted_files.iter().cloned());
                            for cf in &report.corrupt_files {
                                broken_output_files.insert(cf.clone());
                            }
                            let clean_reason = sanitize_error_paths_for_config(&reason, cfg);
                            tracing::warn!(
                                component = "unpack",
                                nzo_id = %job.nzo_id,
                                depth = depth + 1,
                                format = archive_format_label(Some(report.format)),
                                archive = %arch_name,
                                error = %clean_reason,
                                encrypted_policy = ?cfg.pause_on_pwrar,
                                keep_broken_archives = cfg.keep_broken_archives,
                                retained_files = report.extracted_files.len(),
                                broken_files = report.corrupt_files.len(),
                                elapsed_ms = extract_elapsed_ms,
                                "Nested archive extraction partially failed (keep_broken_archives)"
                            );
                            let warn_msg = format!(
                                "Recursive unpack depth {} partial (keep_broken): {clean_reason}; retained {} file(s) ({} marked broken)",
                                depth + 1,
                                report.extracted_files.len(),
                                report.corrupt_files.len()
                            );
                            partial_broken_reasons.push(clean_reason);
                            *partial_broken_pp_status |= 2;
                            unpack_actions.push(warn_msg.clone());
                            if report.collision_renames > 0 {
                                unpack_actions.push(format!(
                                    "Renamed {} colliding archive member(s)",
                                    report.collision_renames
                                ));
                            }
                            let _ = store.record_warning("WARNING", &warn_msg);
                        }
                        ExtractOutcome::Corrupt(err) if cfg.keep_broken_archives => {
                            let clean_err = sanitize_error_paths_for_config(&err, cfg);
                            tracing::warn!(
                                component = "unpack",
                                nzo_id = %job.nzo_id,
                                depth = depth + 1,
                                format = arch_fmt_label,
                                archive = %arch_name,
                                error = %clean_err,
                                encrypted_policy = ?cfg.pause_on_pwrar,
                                keep_broken_archives = cfg.keep_broken_archives,
                                retained_files = 0usize,
                                broken_files = 1usize,
                                elapsed_ms = extract_elapsed_ms,
                                "Nested archive corrupt; continuing due to keep_broken_archives"
                            );
                            let warn_msg = format!(
                                "Recursive unpack depth {} corrupt (keep_broken): {clean_err}",
                                depth + 1
                            );
                            partial_broken_reasons.push(clean_err);
                            *partial_broken_pp_status |= 2;
                            broken_output_files.insert(arch.clone());
                            unpack_actions.push(warn_msg.clone());
                            let _ = store.record_warning("WARNING", &warn_msg);
                        }
                        ExtractOutcome::WrongPassword { .. } => {
                            let _ = std::fs::remove_dir_all(&unpack_staging);
                            script_ctx.encrypted = true;
                            tracing::warn!(
                                component = "unpack",
                                nzo_id = %job.nzo_id,
                                depth = depth + 1,
                                format = arch_fmt_label,
                                archive = %arch_name,
                                error = "wrong_or_missing_password",
                                candidates_tried = passwords.len(),
                                password_sources = %pw_sources,
                                encrypted_policy = ?cfg.pause_on_pwrar,
                                keep_broken_archives = cfg.keep_broken_archives,
                                retained_files = 0usize,
                                broken_files = 0usize,
                                elapsed_ms = extract_elapsed_ms,
                                "Nested archive extraction failed: password required or rejected"
                            );
                            let msg = if passwords.is_empty() {
                                format!(
                                    "Recursive unpack depth {} failed, archive requires a password",
                                    depth + 1
                                )
                            } else {
                                let sources: Vec<&str> =
                                    passwords.iter().map(|c| c.source.as_str()).collect();
                                format!(
                                    "Recursive unpack depth {} failed: decryption or integrity check failed (tried password sources: {})",
                                    depth + 1,
                                    sources.join(", ")
                                )
                            };
                            unpack_actions.push(msg.clone());
                            stages.push(StageLogEntry {
                                name: "Unpack".into(),
                                actions: unpack_actions,
                            });
                            return match cfg.pause_on_pwrar {
                                EncryptedArchivePolicy::Pause => {
                                    if used_direct_unpack {
                                        if let Ok(files) = list_non_meta_files(&job.work_dir) {
                                            if !files.is_empty() {
                                                persist_postproc_checkpoint(
                                                    store,
                                                    &job.nzo_id,
                                                    &job.work_dir,
                                                    "unpack",
                                                    verified_ok,
                                                    &files,
                                                )
                                                .await;
                                            }
                                        }
                                    }
                                    Ok(UnpackStageOutcome::Finish(PostProcResult::Paused {
                                        reason: msg,
                                        stages: std::mem::take(stages),
                                    }))
                                }
                                EncryptedArchivePolicy::Abort | EncryptedArchivePolicy::Ignore => {
                                    job.fail_message = msg.clone();
                                    let script_log = maybe_run_pp_script(
                                        cfg,
                                        job,
                                        &job.work_dir,
                                        2,
                                        false,
                                        &[],
                                        primary_group,
                                        script_ctx,
                                        faults,
                                    )
                                    .await;
                                    Ok(UnpackStageOutcome::Finish(PostProcResult::Failed {
                                        reason: msg,
                                        stages: std::mem::take(stages),
                                        script_log,
                                    }))
                                }
                            };
                        }
                        ExtractOutcome::Corrupt(err) => {
                            let _ = std::fs::remove_dir_all(&unpack_staging);
                            let clean_err = sanitize_error_paths_for_config(&err, cfg);
                            tracing::error!(
                                component = "unpack",
                                nzo_id = %job.nzo_id,
                                depth = depth + 1,
                                format = arch_fmt_label,
                                archive = %arch_name,
                                error = %clean_err,
                                encrypted_policy = ?cfg.pause_on_pwrar,
                                keep_broken_archives = cfg.keep_broken_archives,
                                retained_files = 0usize,
                                broken_files = 0usize,
                                elapsed_ms = extract_elapsed_ms,
                                "Nested archive extraction failed"
                            );
                            let reason =
                                format!("Recursive unpack depth {} failed: {clean_err}", depth + 1);
                            unpack_actions.push(reason.clone());
                            stages.push(StageLogEntry {
                                name: "Unpack".into(),
                                actions: unpack_actions,
                            });
                            job.fail_message = reason.clone();
                            let script_log = maybe_run_pp_script(
                                cfg,
                                job,
                                &job.work_dir,
                                2,
                                false,
                                &[],
                                primary_group,
                                script_ctx,
                                faults,
                            )
                            .await;
                            return Ok(UnpackStageOutcome::Finish(PostProcResult::Failed {
                                reason,
                                stages: std::mem::take(stages),
                                script_log,
                            }));
                        }
                    }
                }
                if !unpacked_round {
                    break;
                }

                // Verify and repair any newly extracted inner PAR2 sets before the next unpack depth.
                match run_nested_par2_verify_and_repair(
                    cfg,
                    store,
                    job,
                    &unpack_staging,
                    &nested_par2_cache,
                    &mut processed_inner_par2_sets,
                    par2_verify_reports,
                    par2_repair_reports,
                    stages,
                    partial_broken_reasons,
                    partial_broken_pp_status,
                    broken_output_files,
                    cancel,
                )
                .await
                {
                    Ok(NestedPar2Outcome::Ok(mutations)) => {
                        apply_nested_par2_mutations(&mut expected_extracted_files, mutations);
                    }
                    Ok(NestedPar2Outcome::Failed(msg)) => {
                        let _ = std::fs::remove_dir_all(&unpack_staging);
                        if !unpack_actions.is_empty() {
                            stages.push(StageLogEntry {
                                name: "Unpack".into(),
                                actions: unpack_actions,
                            });
                        }
                        job.fail_message = msg.clone();
                        let script_log = maybe_run_pp_script(
                            cfg,
                            job,
                            &job.work_dir,
                            1,
                            false,
                            &[],
                            primary_group,
                            script_ctx,
                            faults,
                        )
                        .await;
                        return Ok(UnpackStageOutcome::Finish(PostProcResult::Failed {
                            reason: msg,
                            stages: std::mem::take(stages),
                            script_log,
                        }));
                    }
                    Err(NzbError::Cancelled) => {
                        let _ = std::fs::remove_dir_all(&unpack_staging);
                        return Err(NzbError::Cancelled);
                    }
                    Err(e) => return Err(e),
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

#[cfg(test)]
mod tests {
    use super::{append_extra_nzb_meta_passwords, summarize_password_sources};
    use nzbrush_core::archive::resolve_password_candidates;

    #[test]
    fn p3_3_extra_retry_passwords_get_unique_tags_before_password_file() {
        let tmp = tempfile::tempdir().unwrap();
        let pw_file = tmp.path().join("passwords.txt");
        std::fs::write(&pw_file, "file_pw_1\nretry_two\nfile_pw_3\n").unwrap();

        let mut candidates = resolve_password_candidates(
            Some("primary_pw"),
            None,
            Some("primary_pw"),
            None,
            Some(&pw_file),
        );
        append_extra_nzb_meta_passwords(
            &mut candidates,
            &[
                "primary_pw".to_string(), // already higher-priority -> deduped
                " retry_one ".to_string(),
                "retry_two".to_string(), // supersedes password_file:2
            ],
        );

        let pairs: Vec<(&str, &str)> = candidates
            .iter()
            .map(|c| (c.source.as_str(), c.value.as_str()))
            .collect();
        assert_eq!(
            pairs,
            vec![
                ("manual", "primary_pw"),
                ("nzb_meta:retry:1", " retry_one "),
                ("nzb_meta:retry:1:trimmed", "retry_one"),
                ("nzb_meta:retry:2", "retry_two"),
                ("password_file:1", "file_pw_1"),
                ("password_file:3", "file_pw_3"),
            ]
        );
        assert_eq!(
            summarize_password_sources(&candidates),
            "manual,nzb_meta:retry:1,nzb_meta:retry:1:trimmed,nzb_meta:retry:2,password_file(2)"
        );
    }
}
