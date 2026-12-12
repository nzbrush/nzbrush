use super::super::archive_ops::{collect_rar_candidates, run_rar_recovery_in_dir};
use super::super::fs_ops::{list_non_meta_files, sanitize_error_paths_for_config};
use super::super::par2_helpers::{append_repair_stage_actions, record_rar_repaired_paths};
use super::super::PostProcResult;
use super::{apply_outer_extract_outcome, OuterUnpackFoldCtx};
use nzbrush_core::archive::{
    detect_archive_format, extract_archive_set_into_slot, ArchiveFormat, ExtractOptions,
    ExtractOutcome, PasswordCandidate,
};
use nzbrush_core::config::StorageIoProfile;
use nzbrush_core::error::{NzbError, Result};
use nzbrush_core::state::JobStatus;
use nzbrush_core::storage::{detect_storage_io_profile, ResolvedStorageProfile};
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
    let cpu_parallelism = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    compute_parallel_unpack_workers(archive_count, usize::MAX, cpu_parallelism, 4)
}

fn compute_parallel_unpack_workers(
    archive_count: usize,
    requested_concurrency: usize,
    cpu_parallelism: usize,
    storage_limit: usize,
) -> usize {
    if archive_count <= 1 {
        return 1;
    }
    let cpu_cap = cpu_parallelism.clamp(1, 4);
    requested_concurrency
        .max(1)
        .min(cpu_cap)
        .min(storage_limit.max(1))
        .min(archive_count)
}

/// Resolve storage-profile-bounded parallel unpack concurrency (`1..=4` on SSD, `1..=2` on HDD),
/// inspecting both `work_dir` (archive read source) and `unpack_staging` (extraction write target)
/// so rotational storage on either path caps concurrent extraction workers to `2`.
pub(super) fn parallel_concurrency_for_storage(
    archive_count: usize,
    requested_concurrency: usize,
    unpack_staging: &Path,
    work_dir: &Path,
    configured_profile: StorageIoProfile,
) -> (usize, ResolvedStorageProfile) {
    let staging_params = detect_storage_io_profile(unpack_staging, configured_profile);
    let work_params = if unpack_staging == work_dir || unpack_staging.parent() == Some(work_dir) {
        staging_params
    } else {
        detect_storage_io_profile(work_dir, configured_profile)
    };
    let resolved_profile = if staging_params.profile == ResolvedStorageProfile::Hdd
        || work_params.profile == ResolvedStorageProfile::Hdd
    {
        ResolvedStorageProfile::Hdd
    } else {
        ResolvedStorageProfile::Ssd
    };
    let storage_limit = staging_params
        .parallel_unpack_limit
        .min(work_params.parallel_unpack_limit);
    let cpu_parallelism = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    let workers = compute_parallel_unpack_workers(
        archive_count,
        requested_concurrency,
        cpu_parallelism,
        storage_limit,
    );
    (workers, resolved_profile)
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
    let (concurrency, storage_profile) = parallel_concurrency_for_storage(
        first_archives.len(),
        concurrency,
        ctx.unpack_staging,
        &ctx.job.work_dir,
        ctx.cfg.storage_io_profile,
    );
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
        storage_profile = ?storage_profile,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fault::FaultInjector;
    use crate::scripts::PostProcScriptContext;
    use nzbrush_core::config::{Config, PostProcessLevel, Priority};
    use nzbrush_core::nzb::{NzbDocument, NzbFile, NzbMeta, NzbSegment};
    use nzbrush_core::state::{JobRecord, JobSource, StageLogEntry, StateStore};
    use nzbrush_core::storage::StorageProfileParams;
    use std::collections::HashSet;

    fn make_single_entry_zip(entry_name: &str, payload: &[u8]) -> Vec<u8> {
        let name_b = entry_name.as_bytes();
        let crc = crc32fast::hash(payload);
        let len = payload.len() as u32;
        let mut out = Vec::new();
        out.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_b);
        out.extend_from_slice(payload);

        let cd_offset = out.len() as u32;
        let mut cd = Vec::new();
        cd.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&len.to_le_bytes());
        cd.extend_from_slice(&len.to_le_bytes());
        cd.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(name_b);

        let cd_len = cd.len() as u32;
        out.extend_from_slice(&cd);
        out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&cd_len.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn parallel_unpack_storage_profile_caps_hdd_to_two_and_ssd_to_four() {
        let ssd_limit = StorageProfileParams::ssd().parallel_unpack_limit;
        let hdd_limit = StorageProfileParams::hdd().parallel_unpack_limit;
        assert_eq!(ssd_limit, 4);
        assert_eq!(hdd_limit, 2);

        assert_eq!(compute_parallel_unpack_workers(0, 4, 8, ssd_limit), 1);
        assert_eq!(compute_parallel_unpack_workers(1, 4, 8, ssd_limit), 1);
        assert_eq!(compute_parallel_unpack_workers(6, 4, 8, ssd_limit), 4);
        assert_eq!(compute_parallel_unpack_workers(6, 4, 8, hdd_limit), 2);
        assert_eq!(compute_parallel_unpack_workers(3, 4, 8, ssd_limit), 3);
        assert_eq!(compute_parallel_unpack_workers(3, 4, 8, hdd_limit), 2);

        let tmp = tempfile::tempdir().unwrap();
        let work_dir = tmp.path().join("work");
        let staging_dir = tmp.path().join("staging");
        std::fs::create_dir_all(&work_dir).unwrap();
        std::fs::create_dir_all(&staging_dir).unwrap();

        let (hdd_workers, hdd_prof) =
            parallel_concurrency_for_storage(6, 4, &staging_dir, &work_dir, StorageIoProfile::Hdd);
        assert_eq!(hdd_prof, ResolvedStorageProfile::Hdd);
        assert!(hdd_workers <= 2);
        if parallel_concurrency_for(6) >= 2 {
            assert_eq!(hdd_workers, 2);
        }

        let (ssd_workers, ssd_prof) =
            parallel_concurrency_for_storage(6, 4, &staging_dir, &work_dir, StorageIoProfile::Ssd);
        assert_eq!(ssd_prof, ResolvedStorageProfile::Ssd);
        assert_eq!(ssd_workers, parallel_concurrency_for(6));
    }

    #[tokio::test]
    async fn parallel_unpack_extracts_multiple_sets_under_hdd_and_ssd_profiles() {
        for profile in [StorageIoProfile::Hdd, StorageIoProfile::Ssd] {
            let tmp = tempfile::tempdir().unwrap();
            let mut cfg = Config::with_base_dir(tmp.path().join("data"));
            cfg.storage_io_profile = profile;
            cfg.ensure_dirs().unwrap();

            let work_dir = cfg.download_dir.join("multi_zip_job");
            let unpack_staging = work_dir.join("_UNPACK_");
            std::fs::create_dir_all(&unpack_staging).unwrap();

            let mut first_archives = Vec::new();
            let mut nzb_files = Vec::new();
            for idx in 0..4 {
                let arch_name = format!("set_{idx}.zip");
                let member_name = format!("out_{idx}.bin");
                let payload = format!("payload-{profile:?}-{idx}").into_bytes();
                let zip_bytes = make_single_entry_zip(&member_name, &payload);
                let arch_path = work_dir.join(&arch_name);
                std::fs::write(&arch_path, &zip_bytes).unwrap();
                first_archives.push(arch_path);
                nzb_files.push(NzbFile {
                    poster: "test@example.com".into(),
                    date: 1_700_000_000,
                    subject: format!("\"{arch_name}\" yEnc (1/1)"),
                    filename: arch_name,
                    groups: vec!["alt.binaries.test".into()],
                    segments: vec![NzbSegment {
                        number: 1,
                        bytes: 512,
                        message_id: format!("seg_{idx}@test"),
                    }],
                });
            }

            let store = Arc::new(StateStore::open(cfg.admin_dir.join("state.sqlite")).unwrap());
            let mut job = JobRecord {
                nzo_id: format!("nzo_par_{profile:?}"),
                name: "multi_zip_job".into(),
                source: JobSource {
                    kind: "local".into(),
                    origin: "test".into(),
                    original_filename: Some("multi.nzb".into()),
                },
                category: "*".into(),
                priority: Priority::Normal,
                pp_level: PostProcessLevel::Delete,
                script: "None".into(),
                password: None,
                status: JobStatus::Unpacking,
                paused: false,
                fail_message: String::new(),
                recovered_incomplete: false,
                recovered_files: 0,
                recovered_segments: 0,
                warnings: Vec::new(),
                content_hash: format!("hash_par_{profile:?}"),
                failure_url: None,
                work_dir: work_dir.clone(),
                final_dir: None,
                queue_order: 0,
                created_at: 1_700_000_000,
                completed_at: None,
                bytes_total: 0,
                bytes_downloaded: 0,
                post_date: None,
                retry_count: 0,
                pre_check_done: false,
                duplicate_of: None,
                published: false,
                stage_log: Vec::new(),
            };
            let nzb = NzbDocument {
                meta: NzbMeta::default(),
                files: nzb_files,
                content_hash: job.content_hash.clone(),
            };
            store.insert_job(&job, &nzb).unwrap();

            let mut work_files = first_archives.clone();
            let faults = FaultInjector::default();
            let cancel = Arc::new(AtomicBool::new(false));
            let mut outer_rar_recovery_attempted = false;
            let mut stages: Vec<StageLogEntry> = Vec::new();
            let mut unpack_actions = Vec::new();
            let mut partial_broken_reasons = Vec::new();
            let mut partial_broken_pp_status = 0i32;
            let mut broken_output_files = HashSet::new();
            let mut rar_repaired_paths = HashSet::new();
            let mut script_ctx = PostProcScriptContext::default();
            let mut extracted_any = false;
            let mut expected_extracted_files = Vec::new();
            let mut archive_source_files = HashSet::new();

            let mut fold_ctx = OuterUnpackFoldCtx {
                cfg: &cfg,
                store: &store,
                job: &mut job,
                primary_group: "alt.binaries.test",
                passwords: &[],
                pw_sources: "none",
                faults: &faults,
                cancel: &cancel,
                unpack_staging: &unpack_staging,
                outer_rar_recovery_attempted: &mut outer_rar_recovery_attempted,
                stages: &mut stages,
                unpack_actions: &mut unpack_actions,
                partial_broken_reasons: &mut partial_broken_reasons,
                partial_broken_pp_status: &mut partial_broken_pp_status,
                broken_output_files: &mut broken_output_files,
                rar_repaired_paths: &mut rar_repaired_paths,
                script_ctx: &mut script_ctx,
                extracted_any: &mut extracted_any,
                expected_extracted_files: &mut expected_extracted_files,
                archive_source_files: &mut archive_source_files,
            };

            let res =
                unpack_outer_archives_parallel(&first_archives, &mut work_files, 4, &mut fold_ctx)
                    .await
                    .unwrap();
            assert!(res.is_none());
            assert!(extracted_any);
            assert_eq!(expected_extracted_files.len(), 4);
            for idx in 0..4 {
                let expected = format!("payload-{profile:?}-{idx}").into_bytes();
                assert_eq!(
                    std::fs::read(unpack_staging.join(format!("out_{idx}.bin"))).unwrap(),
                    expected
                );
                assert!(!unpack_staging
                    .join(format!("._nzbrush_par_set_{idx}"))
                    .exists());
            }
        }
    }
}
