use super::super::archive_ops::{collect_rar_candidates, run_rar_recovery_in_dir};
use super::super::fs_ops::{list_non_meta_files, sanitize_error_paths_for_config};
use super::super::par2_helpers::{append_repair_stage_actions, record_rar_repaired_paths};
use super::super::PostProcResult;
use super::{apply_outer_extract_outcome, OuterUnpackFoldCtx};
use nzbrush_core::archive::{
    detect_archive_format, extract_archive_set_into_slot, ArchiveFormat, ExtractOptions,
    ExtractOutcome, PasswordCandidate,
};
use nzbrush_core::error::{NzbError, Result};
use nzbrush_core::state::JobStatus;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

async fn run_extract_into_slot_blocking(
    arch: &Path,
    all_files: &[PathBuf],
    slot_dir: &Path,
    extract_opts: ExtractOptions,
    passwords: &[PasswordCandidate],
    cancel: &Arc<AtomicBool>,
) -> Result<(ExtractOutcome, HashMap<PathBuf, PathBuf>)> {
    let arch_c = arch.to_path_buf();
    let files_c = all_files.to_vec();
    let slot_c = slot_dir.to_path_buf();
    let passwords_c = passwords.to_vec();
    let cancel_c = Arc::clone(cancel);
    let span = tracing::Span::current();
    tokio::task::spawn_blocking(move || {
        let _enter = span.enter();
        extract_archive_set_into_slot(
            &arch_c,
            &files_c,
            &slot_c,
            extract_opts,
            &passwords_c,
            Some(&cancel_c),
        )
    })
    .await
    .map_err(|je| NzbError::Archive(format!("Unpack worker panicked: {je}")))?
}

/// Compute bounded worker concurrency (`1..=4`) for independent outer archive sets.
pub(super) fn parallel_concurrency_for(archive_count: usize) -> usize {
    if archive_count <= 1 {
        return 1;
    }
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 4)
        .min(archive_count)
}

/// RAII cleanup guard ensuring zero `._nzbrush_par_set_*` slot directories ever survive in
/// `unpack_staging` across normal completion, cancellation, password/corrupt failure, or panic.
struct ParallelSlotDirsGuard {
    slot_dirs: Vec<PathBuf>,
}

impl ParallelSlotDirsGuard {
    fn new(unpack_staging: &Path, count: usize) -> Self {
        let slot_dirs: Vec<PathBuf> = (0..count)
            .map(|idx| unpack_staging.join(format!("._nzbrush_par_set_{idx}")))
            .collect();
        for dir in &slot_dirs {
            if dir.exists() {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
        Self { slot_dirs }
    }

    fn cleanup_now(&self) {
        for dir in &self.slot_dirs {
            if dir.exists() {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    }
}

impl Drop for ParallelSlotDirsGuard {
    fn drop(&mut self) {
        self.cleanup_now();
    }
}

struct SlotExtractResult {
    arch_fmt: Option<ArchiveFormat>,
    is_rar: bool,
    elapsed_ms: u64,
    outcome: Result<(ExtractOutcome, HashMap<PathBuf, PathBuf>)>,
}

/// Extract multiple independent outer archive sets in parallel into isolated per-set staging
/// subdirectories (`._nzbrush_par_set_{idx}`), join all blocking workers before touching
/// `job.work_dir`, and fold results deterministically in `0..first_archives.len()` order.
pub(super) async fn unpack_outer_archives_parallel(
    first_archives: &[PathBuf],
    work_files: &mut Vec<PathBuf>,
    concurrency: usize,
    ctx: &mut OuterUnpackFoldCtx<'_>,
) -> Result<Option<PostProcResult>> {
    let slot_guard = ParallelSlotDirsGuard::new(ctx.unpack_staging, first_archives.len());
    let extract_opts = ExtractOptions {
        flat: ctx.cfg.flat_unpack,
        keep_broken: ctx.cfg.keep_broken_archives,
    };

    let archives_arc = Arc::new(first_archives.to_vec());
    let slot_dirs_arc = Arc::new(slot_guard.slot_dirs.clone());
    let work_files_arc = Arc::new(work_files.clone());
    let passwords_arc = Arc::new(ctx.passwords.to_vec());
    let next_idx = Arc::new(AtomicUsize::new(0));
    let stop_scheduling = Arc::new(AtomicBool::new(false));
    let allow_rar_corrupt_continue = !*ctx.outer_rar_recovery_attempted;

    tracing::debug!(
        component = "unpack",
        nzo_id = %ctx.job.nzo_id,
        sets = first_archives.len(),
        concurrency,
        "Starting parallel multi-archive extraction"
    );

    let mut handles = Vec::with_capacity(concurrency);
    for _ in 0..concurrency {
        let archives_w = Arc::clone(&archives_arc);
        let slot_dirs_w = Arc::clone(&slot_dirs_arc);
        let work_files_w = Arc::clone(&work_files_arc);
        let passwords_w = Arc::clone(&passwords_arc);
        let next_idx_w = Arc::clone(&next_idx);
        let stop_w = Arc::clone(&stop_scheduling);
        let cancel_w = Arc::clone(ctx.cancel);
        let span = tracing::Span::current();

        handles.push(tokio::task::spawn_blocking(move || {
            let _enter = span.enter();
            let mut completed = Vec::new();
            loop {
                if cancel_w.load(Ordering::Relaxed) || stop_w.load(Ordering::Relaxed) {
                    break;
                }
                let idx = next_idx_w.fetch_add(1, Ordering::Relaxed);
                if idx >= archives_w.len() {
                    break;
                }
                let arch = &archives_w[idx];
                let slot_dir = &slot_dirs_w[idx];
                let arch_fmt = detect_archive_format(arch);
                let is_rar = matches!(arch_fmt, Some(ArchiveFormat::Rar4 | ArchiveFormat::Rar5));
                let start = Instant::now();
                // Pass ONLY the real user cancellation token `cancel_w` so in-flight sibling sets
                // never spuriously return `NzbError::Cancelled` when another set hits WrongPassword.
                let outcome = extract_archive_set_into_slot(
                    arch,
                    &work_files_w,
                    slot_dir,
                    extract_opts,
                    &passwords_w,
                    Some(&cancel_w),
                );
                let elapsed_ms = start.elapsed().as_millis() as u64;
                let should_stop = match &outcome {
                    Err(_) => true,
                    Ok((ExtractOutcome::WrongPassword { .. }, _)) => true,
                    Ok((ExtractOutcome::Corrupt(_), _)) => !is_rar || !allow_rar_corrupt_continue,
                    Ok((ExtractOutcome::Success(_) | ExtractOutcome::PartialCorrupt { .. }, _)) => {
                        false
                    }
                };
                if should_stop {
                    stop_w.store(true, Ordering::Relaxed);
                }
                completed.push((
                    idx,
                    SlotExtractResult {
                        arch_fmt,
                        is_rar,
                        elapsed_ms,
                        outcome,
                    },
                ));
            }
            completed
        }));
    }

    // Await ALL spawned blocking tasks to completion before touching `job.work_dir` or folding
    // outcomes so zero background threads are still reading `work_dir`.
    let mut slot_results: Vec<Option<SlotExtractResult>> =
        (0..first_archives.len()).map(|_| None).collect();
    let mut worker_panic: Option<NzbError> = None;
    for handle in handles {
        match handle.await {
            Ok(batch) => {
                for (idx, res) in batch {
                    slot_results[idx] = Some(res);
                }
            }
            Err(je) => {
                stop_scheduling.store(true, Ordering::Relaxed);
                if worker_panic.is_none() {
                    worker_panic = Some(NzbError::Archive(format!("Unpack worker panicked: {je}")));
                }
            }
        }
    }
    if let Some(err) = worker_panic {
        slot_guard.cleanup_now();
        if ctx.cancel.load(Ordering::Relaxed) {
            let _ = std::fs::remove_dir_all(ctx.unpack_staging);
            return Err(NzbError::Cancelled);
        }
        return Err(err);
    }

    // Deterministic `0..first_archives.len()` sequential fold & RAR `.rev`/RR recovery.
    for (idx, arch) in first_archives.iter().enumerate() {
        if ctx.cancel.load(Ordering::Relaxed) {
            slot_guard.cleanup_now();
            let _ = std::fs::remove_dir_all(ctx.unpack_staging);
            return Err(NzbError::Cancelled);
        }
        let slot_dir = &slot_guard.slot_dirs[idx];
        let arch_name = arch
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| arch.display().to_string());

        let (arch_fmt, is_rar, mut extract_elapsed_ms, mut outcome, mut desired_targets) =
            match slot_results[idx].take() {
                Some(res) => match res.outcome {
                    Ok((o, desired)) => (res.arch_fmt, res.is_rar, res.elapsed_ms, o, desired),
                    Err(NzbError::Cancelled) => {
                        slot_guard.cleanup_now();
                        let _ = std::fs::remove_dir_all(ctx.unpack_staging);
                        return Err(NzbError::Cancelled);
                    }
                    Err(e) => {
                        slot_guard.cleanup_now();
                        return Err(e);
                    }
                },
                None => {
                    let fmt = detect_archive_format(arch);
                    let rar = matches!(fmt, Some(ArchiveFormat::Rar4 | ArchiveFormat::Rar5));
                    let start = Instant::now();
                    let (o, desired) = match run_extract_into_slot_blocking(
                        arch,
                        work_files,
                        slot_dir,
                        extract_opts,
                        ctx.passwords,
                        ctx.cancel,
                    )
                    .await
                    {
                        Ok(pair) => pair,
                        Err(NzbError::Cancelled) => {
                            slot_guard.cleanup_now();
                            let _ = std::fs::remove_dir_all(ctx.unpack_staging);
                            return Err(NzbError::Cancelled);
                        }
                        Err(e) => {
                            slot_guard.cleanup_now();
                            return Err(e);
                        }
                    };
                    (fmt, rar, start.elapsed().as_millis() as u64, o, desired)
                }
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
            let rrep = match run_rar_recovery_in_dir(&ctx.job.work_dir, rar_cands, ctx.cancel).await
            {
                Ok(r) => r,
                Err(NzbError::Cancelled) => {
                    slot_guard.cleanup_now();
                    let _ = std::fs::remove_dir_all(ctx.unpack_staging);
                    return Err(NzbError::Cancelled);
                }
                Err(e) => {
                    slot_guard.cleanup_now();
                    return Err(e);
                }
            };
            if ctx.job.status != JobStatus::Unpacking {
                ctx.job.status = JobStatus::Unpacking;
                let _ = ctx.store.update_job_progress(ctx.job);
            }
            if rrep.did_repair() {
                record_rar_repaired_paths(&ctx.job.work_dir, &rrep, ctx.rar_repaired_paths);
                if slot_dir.exists() {
                    let _ = std::fs::remove_dir_all(slot_dir);
                }
                for j in (idx + 1)..first_archives.len() {
                    let invalidate = slot_results[j].as_ref().is_some_and(|r| {
                        r.is_rar
                            && matches!(
                                r.outcome,
                                Ok((
                                    ExtractOutcome::Corrupt(_)
                                        | ExtractOutcome::PartialCorrupt { .. },
                                    _
                                ))
                            )
                    });
                    if invalidate {
                        slot_results[j] = None;
                        let later_slot = &slot_guard.slot_dirs[j];
                        if later_slot.exists() {
                            let _ = std::fs::remove_dir_all(later_slot);
                        }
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
                let retry_start = Instant::now();
                let (retried_outcome, retried_desired) = match run_extract_into_slot_blocking(
                    arch,
                    work_files,
                    slot_dir,
                    extract_opts,
                    ctx.passwords,
                    ctx.cancel,
                )
                .await
                {
                    Ok(pair) => pair,
                    Err(NzbError::Cancelled) => {
                        slot_guard.cleanup_now();
                        let _ = std::fs::remove_dir_all(ctx.unpack_staging);
                        return Err(NzbError::Cancelled);
                    }
                    Err(e) => {
                        slot_guard.cleanup_now();
                        return Err(e);
                    }
                };
                outcome = retried_outcome;
                desired_targets = retried_desired;
                extract_elapsed_ms =
                    extract_elapsed_ms.saturating_add(retry_start.elapsed().as_millis() as u64);
            }
        }

        match &mut outcome {
            ExtractOutcome::Success(rep) => {
                rep.relocate_from_slot_dir_with_desired(
                    slot_dir,
                    ctx.unpack_staging,
                    &desired_targets,
                )?;
                if slot_dir.exists() {
                    let _ = std::fs::remove_dir_all(slot_dir);
                }
            }
            ExtractOutcome::PartialCorrupt { report, .. } => {
                report.relocate_from_slot_dir_with_desired(
                    slot_dir,
                    ctx.unpack_staging,
                    &desired_targets,
                )?;
                if slot_dir.exists() {
                    let _ = std::fs::remove_dir_all(slot_dir);
                }
            }
            ExtractOutcome::WrongPassword { .. } | ExtractOutcome::Corrupt(_) => {
                slot_guard.cleanup_now();
            }
        }

        if let Some(finish) =
            apply_outer_extract_outcome(ctx, &arch_name, arch_fmt, extract_elapsed_ms, outcome)
                .await?
        {
            slot_guard.cleanup_now();
            return Ok(Some(finish));
        }
    }

    slot_guard.cleanup_now();
    Ok(None)
}
