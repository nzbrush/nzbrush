pub(crate) use types::{hold_downloads, PauseContext, PAUSE_CONTEXT};
mod archive_ops;
mod async_gc;
mod completeness;
mod du_reuse;
mod fs_ops;
use fs_ops::priority;
pub(crate) use priority::{measure, with_progress};
mod par2_helpers;
mod publish;
mod snapshot;
#[cfg(test)]
mod tests;
mod types;
mod unpack;
pub(crate) mod unpack_io;
mod verify;

pub(crate) use archive_ops::has_explicit_archive_or_volume_ext;
#[allow(unused_imports)]
pub(crate) use async_gc::{flush_async_gc, pending_async_gc_count, retire_work_dir_after_publish};
pub(crate) use du_reuse::is_archive_or_volume_path;
pub(crate) use fs_ops::conflict::shared_destination_key;
#[cfg(windows)]
pub(crate) use fs_ops::windows_file_identity;
#[cfg(test)]
pub(crate) use fs_ops::{
    cleanup_target_fs_staging_dirs_for_job, move_dir_contents_locked, publish_directory_unique,
};
pub(crate) use fs_ops::{
    collect_intact_prefix_paths, collect_intact_prefix_paths_for_files,
    extract_braced_password_after_cat_prefix, insert_normalized_path, is_par2_file_path,
    is_primary_par2_file_path, list_non_meta_files, resolve_job_target_dir,
    sanitize_error_paths_for_config, split_leading_category_prefix,
    sweep_orphaned_target_fs_staging_dirs, PathMatchIndex,
};
pub(crate) use par2_helpers::par2_set_has_complete_index;
#[allow(unused_imports)]
pub(crate) use types::format_par2_recovery_fetch_action;
pub use types::{Par2RecoveryFetchReport, Par2VolumeFetcher, PostProcPerfSnapshot, PostProcResult};
pub(crate) use unpack::{
    append_extra_nzb_meta_passwords, load_job_nzb_meta_passwords, unpack_filename_password,
};

#[cfg(test)]
use archive_ops::{find_archive_entrypoints_for_job, NestedPar2Mutations};
use completeness::run_completeness_gate;
#[cfg(test)]
use completeness::{
    consume_matching_reconstructed_spec, file_has_incomplete_assembly,
    is_absent_multivolume_archive_dedup_sibling, is_content_verified_duplicate_of_base,
};
#[cfg(test)]
use du_reuse::{
    apply_nested_par2_mutations, dir_is_case_insensitive, evaluate_direct_unpack_reuse,
    logical_path_eq, swap_first_ascii_case, DirectUnpackReuseDecision, WorkDirPathNormalizer,
};
#[cfg(test)]
use fs_ops::{paths_refer_to_same_file, publish_directory, verify_sfv_files};
#[cfg(test)]
use par2_helpers::{collect_colliding_par2_targets, sync_par2_renamed_job_files};
#[cfg(test)]
use publish::resolve_safe_publish_staging_dest;
use publish::{fail_postproc_with_script, stage_and_publish_output};
use snapshot::JobFileSnapshot;
use types::duration_us;
use unpack::{run_unpack_stage_for_lane, UnpackStageOutcome, UnpackStageOutput};
use verify::{run_verify_and_repair_stage, VerifyStageOutcome};

use crate::fault::FaultInjector;
use crate::scripts::PostProcScriptContext;
#[cfg(test)]
use nzbrush_core::archive::ArchiveFormat;
use nzbrush_core::archive::ExtractReport;
use nzbrush_core::config::{Config, PostProcessLevel};
#[cfg(test)]
use nzbrush_core::config::{EncryptedArchivePolicy, UnwantedExtAction};
#[cfg(test)]
use nzbrush_core::error::NzbError;
use nzbrush_core::error::Result;
use nzbrush_core::par2::StreamingPar2Verifier;
#[cfg(test)]
use nzbrush_core::par2::{is_quick_check_ignored_file, Par2RepairReport, Par2Set};
#[cfg(test)]
use nzbrush_core::state::strip_dedup_filename_suffix;
use nzbrush_core::state::{JobRecord, JobStatus, StageLogEntry, StateStore};
#[cfg(test)]
use std::collections::{HashMap, HashSet};
#[cfg(test)]
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
#[cfg(test)]
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;
use tracing::Instrument;

/// Run the complete post-processing pipeline for a job.
#[allow(clippy::too_many_arguments)]
pub async fn run_post_processing<F: Par2VolumeFetcher>(
    cfg: &Config,
    store: &Arc<StateStore>,
    job: &mut JobRecord,
    primary_group: &str,
    download_time: u64,
    download_duration_ms: u64,
    bytes_tried: u64,
    streaming_par2: Option<Arc<StreamingPar2Verifier>>,
    direct_unpack_report: Option<ExtractReport>,
    indexer_header_pw: Option<&str>,
    fetcher: &F,
    faults: &FaultInjector,
    cancel: Arc<AtomicBool>,
) -> Result<PostProcResult> {
    run_post_processing_with_publish_lock(
        cfg,
        store,
        job,
        primary_group,
        download_time,
        download_duration_ms,
        bytes_tried,
        streaming_par2,
        direct_unpack_report,
        indexer_header_pw,
        fetcher,
        faults,
        cancel,
        None,
    )
    .await
}

/// Run the complete post-processing pipeline for a job with an optional shared publish slot lock
/// to serialize atomic unique destination directory/file slot claims across concurrent PP workers.
#[allow(clippy::too_many_arguments)]
pub async fn run_post_processing_with_publish_lock<F: Par2VolumeFetcher>(
    cfg: &Config,
    store: &Arc<StateStore>,
    job: &mut JobRecord,
    primary_group: &str,
    download_time: u64,
    download_duration_ms: u64,
    bytes_tried: u64,
    streaming_par2: Option<Arc<StreamingPar2Verifier>>,
    direct_unpack_report: Option<ExtractReport>,
    indexer_header_pw: Option<&str>,
    fetcher: &F,
    faults: &FaultInjector,
    cancel: Arc<AtomicBool>,
    publish_lock: Option<Arc<parking_lot::Mutex<()>>>,
) -> Result<PostProcResult> {
    run_post_processing_for_lane(
        cfg,
        store,
        job,
        primary_group,
        download_time,
        download_duration_ms,
        bytes_tried,
        streaming_par2,
        direct_unpack_report,
        indexer_header_pw,
        fetcher,
        faults,
        cancel,
        publish_lock,
        false,
    )
    .await
}

/// Run the post-processing pipeline on either the standard lane (`fast_lane == false`) or the
/// fast lane (`fast_lane == true`, which defers back to the standard worker before any heavy
/// PAR2 fetch/repair, RAR recovery, full unpack, nested PAR2, or nested archive work).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_post_processing_for_lane<F: Par2VolumeFetcher>(
    cfg: &Config,
    store: &Arc<StateStore>,
    job: &mut JobRecord,
    primary_group: &str,
    download_time: u64,
    download_duration_ms: u64,
    bytes_tried: u64,
    streaming_par2: Option<Arc<StreamingPar2Verifier>>,
    direct_unpack_report: Option<ExtractReport>,
    indexer_header_pw: Option<&str>,
    fetcher: &F,
    faults: &FaultInjector,
    cancel: Arc<AtomicBool>,
    publish_lock: Option<Arc<parking_lot::Mutex<()>>>,
    fast_lane: bool,
) -> Result<PostProcResult> {
    let pp_span = tracing::error_span!("postproc", nzo_id = %job.nzo_id);
    let work = run_post_processing_inner(
        cfg,
        store,
        job,
        primary_group,
        download_time,
        download_duration_ms,
        bytes_tried,
        streaming_par2,
        direct_unpack_report,
        indexer_header_pw,
        fetcher,
        faults,
        cancel,
        publish_lock,
        fast_lane,
    )
    .instrument(pp_span);
    priority::scope(cfg, work).await
}

/// Reload user-editable queue settings (`name`, `category`, `priority`, `pp_level`, `script`,
/// `password`, `queue_order`) from SQLite onto `job` without overwriting worker progress fields.
pub(super) fn sync_live_user_edits_from_store(store: &StateStore, job: &mut JobRecord) {
    if let Ok(Some(fresh)) = store.get_job(&job.nzo_id) {
        job.name = fresh.name;
        job.category = fresh.category;
        job.priority = fresh.priority;
        job.pp_level = fresh.pp_level;
        job.script = fresh.script;
        job.password = fresh.password;
        job.queue_order = fresh.queue_order;
    }
}

pub(super) fn sync_live_user_edits_with_baseline(
    store: &StateStore,
    job: &mut JobRecord,
    verifying_baseline: Option<&JobRecord>,
) {
    let Some(base) = verifying_baseline else {
        sync_live_user_edits_from_store(store, job);
        return;
    };
    let Ok(Some(fresh)) = store.get_job(&job.nzo_id) else {
        return;
    };
    if fresh.name != base.name {
        job.name = fresh.name;
    }
    if fresh.category != base.category
        || (!fresh.category.is_empty() && fresh.category != "Default")
    {
        job.category = fresh.category;
    }
    if fresh.priority != base.priority || fresh.priority != nzbrush_core::config::Priority::Normal {
        job.priority = fresh.priority;
    }
    if fresh.pp_level != base.pp_level || fresh.pp_level != PostProcessLevel::Delete {
        job.pp_level = fresh.pp_level;
    }
    if fresh.script != base.script || (!fresh.script.is_empty() && fresh.script != "None") {
        job.script = fresh.script;
    }
    if fresh.password != base.password || fresh.password.is_some() {
        job.password = fresh.password;
    }
    if fresh.queue_order != base.queue_order || fresh.queue_order != 0 {
        job.queue_order = fresh.queue_order;
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_post_processing_inner<F: Par2VolumeFetcher>(
    cfg: &Config,
    store: &Arc<StateStore>,
    job: &mut JobRecord,
    primary_group: &str,
    download_time: u64,
    download_duration_ms: u64,
    bytes_tried: u64,
    streaming_par2: Option<Arc<StreamingPar2Verifier>>,
    direct_unpack_report: Option<ExtractReport>,
    indexer_header_pw: Option<&str>,
    fetcher: &F,
    faults: &FaultInjector,
    cancel: Arc<AtomicBool>,
    publish_lock: Option<Arc<parking_lot::Mutex<()>>>,
    fast_lane: bool,
) -> Result<PostProcResult> {
    let verifying_baseline = store
        .get_job(&job.nzo_id)
        .ok()
        .flatten()
        .filter(|b| b.status == JobStatus::Verifying);
    sync_live_user_edits_with_baseline(store, job, verifying_baseline.as_ref());
    check_destination_space(cfg, job).await?;

    if fast_lane {
        let s = job.script.trim();
        let has_script =
            !s.is_empty() && !s.eq_ignore_ascii_case("none") && !s.eq_ignore_ascii_case("default");
        if has_script
            || !cfg.postproc_success_scripts.is_empty()
            || !cfg.postproc_failure_scripts.is_empty()
        {
            return Ok(PostProcResult::DeferToStandardLane {
                reason: "custom_script_configured".into(),
                updated_direct_unpack_report: None,
            });
        }
        if job.pp_level != PostProcessLevel::Download && direct_unpack_report.is_none() {
            return Ok(PostProcResult::DeferToStandardLane {
                reason: "missing_direct_unpack_report".into(),
                updated_direct_unpack_report: None,
            });
        }
    }

    let mut stages: Vec<StageLogEntry> = Vec::new();
    let mut file_snapshot = JobFileSnapshot::new(store, job.nzo_id.clone());
    let mut script_ctx = PostProcScriptContext {
        rpc_id: store.rpc_append_id(&job.nzo_id, None)?,
        rpc_parameters: store.rpc_pp_params(&job.nzo_id)?,
        download_time,
        download_duration_ms,
        bytes_tried,
        ..Default::default()
    };

    // Step 1: Verification & Repair (Level >= 1)
    let mut verify_state = match run_verify_and_repair_stage(
        cfg,
        store,
        job,
        primary_group,
        streaming_par2,
        direct_unpack_report
            .as_ref()
            .map_or(&[][..], |r| r.source_volumes.as_slice()),
        fetcher,
        faults,
        &cancel,
        fast_lane,
        &mut file_snapshot,
        &mut stages,
        &mut script_ctx,
    )
    .await?
    {
        VerifyStageOutcome::Continue(state) => state,
        VerifyStageOutcome::Finish(result) => return Ok(*result),
    };

    // Step 2: Unpack (Level >= 2)
    let rar_repaired_before_unpack = verify_state.rar_repaired_paths.len();
    let par2_repairs_before_unpack = verify_state.par2_repair_reports.len();
    let unpack_stage_start = Instant::now();
    let UnpackStageOutput {
        unpack_staging,
        unpack_on_target_fs,
        remote_staging_guard,
        used_direct_unpack,
        mut archive_source_files,
        expected_extracted_files,
        extracted_any,
    } = match run_unpack_stage_for_lane(
        cfg,
        store,
        job,
        verifying_baseline.as_ref(),
        primary_group,
        direct_unpack_report,
        indexer_header_pw,
        faults,
        &cancel,
        fast_lane,
        verify_state.verified_ok,
        verify_state.had_rar_repair,
        &mut verify_state.outer_rar_recovery_attempted,
        &mut verify_state.par2_verify_reports,
        &mut verify_state.par2_repair_reports,
        &mut stages,
        &mut verify_state.partial_broken_reasons,
        &mut verify_state.partial_broken_pp_status,
        &mut verify_state.broken_output_files,
        &mut verify_state.rar_repaired_paths,
        &mut script_ctx,
    )
    .await?
    {
        UnpackStageOutcome::Continue(output) => output,
        UnpackStageOutcome::Finish(result) => return Ok(result),
    };
    if verify_state.rar_repaired_paths.len() != rar_repaired_before_unpack
        || verify_state.par2_repair_reports.len() != par2_repairs_before_unpack
    {
        file_snapshot.invalidate();
    }
    let unpack_stage_d = unpack_stage_start.elapsed();
    let unpack_ms = if job.pp_level.as_i32() < PostProcessLevel::Unpack.as_i32() {
        0
    } else if !used_direct_unpack && extracted_any {
        (duration_us(unpack_stage_d) / 1000).max(1)
    } else {
        unpack_stage_d.as_millis() as u64
    };

    // Completeness Gate (runs at ALL `pp_level`s, including `PostProcessLevel::Download`)
    let completeness_gate_start = Instant::now();
    sync_live_user_edits_with_baseline(store, job, verifying_baseline.as_ref());
    let gate_failure = run_completeness_gate(
        cfg,
        store,
        &mut file_snapshot,
        job,
        &unpack_staging,
        extracted_any,
        verify_state.verified_ok,
        &verify_state.par2_verify_reports,
        &verify_state.par2_repair_reports,
        &verify_state.par2_reconstructed_from_scratch_specs,
        &verify_state.par2_ignored_missing_specs,
        &verify_state.missing_obf_index_max_bytes,
        &verify_state.obfuscated_par2_allowances,
        &verify_state.sfv_verified_siblings,
        &verify_state.rar_repaired_paths,
        &verify_state.broken_output_files,
        &verify_state.par2_broken_covered_paths,
        &mut archive_source_files,
        &mut verify_state.claimed_protected_paths,
        &mut verify_state.par2_covered_paths,
        &mut verify_state.par2_detected_paths,
        &mut stages,
    )
    .await?;
    verify_state.completeness_us = verify_state
        .completeness_us
        .saturating_add(duration_us(completeness_gate_start.elapsed()));
    if let Some(reason) = gate_failure {
        return Ok(fail_postproc_with_script(
            cfg,
            job,
            1,
            primary_group,
            &script_ctx,
            faults,
            reason,
            stages,
        )
        .await);
    }

    let par2_reread_bytes = verify_state
        .par2_verify_reports
        .iter()
        .map(|r| r.disk_reread_bytes)
        .fold(0u64, u64::saturating_add);
    let pp_perf = PostProcPerfSnapshot {
        par2_verify_ms: if verify_state.par2_verify_us == 0 {
            0
        } else {
            (verify_state.par2_verify_us / 1000).max(1)
        },
        par2_reread_bytes,
        par2_repair_ms: if verify_state.par2_repair_us == 0 {
            0
        } else {
            (verify_state.par2_repair_us / 1000).max(1)
        },
        sfv_rar_verify_ms: verify_state.sfv_rar_verify_us / 1000,
        completeness_ms: verify_state.completeness_us / 1000,
        unpack_ms,
        publish_ms: 0,
        publish_rename_ms: 0,
        cleanup_ms: 0,
        script_ms: 0,
        publish_method: None,
        db_commit_us: verify_state.pp_db_commit_us,
    };

    // Steps 3-6: Stage, cleanup, atomic/cross-FS publish, and post-processing script
    stage_and_publish_output(
        cfg,
        store,
        &mut file_snapshot,
        job,
        verifying_baseline.as_ref(),
        primary_group,
        faults,
        cancel,
        publish_lock,
        unpack_staging,
        unpack_on_target_fs,
        remote_staging_guard,
        used_direct_unpack,
        extracted_any,
        expected_extracted_files,
        archive_source_files,
        verify_state.claimed_protected_paths,
        verify_state.broken_output_files,
        verify_state.verified_ok,
        verify_state.partial_broken_reasons,
        verify_state.partial_broken_pp_status,
        verify_state.par2_verify_reports,
        verify_state.par2_repair_reports,
        stages,
        script_ctx,
        pp_perf,
    )
    .await
}

fn retry_publish_target(target: &std::path::Path, kind: std::io::ErrorKind) -> bool {
    use std::io::ErrorKind;
    match kind {
        ErrorKind::PermissionDenied => false,
        // Windows create_dir_all can report ERROR_ALREADY_EXISTS for a blocked
        // ancestor. Retry only when the leaf is absent, never on a file or link
        // occupying the destination itself.
        ErrorKind::AlreadyExists => target
            .symlink_metadata()
            .is_err_and(|e| matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory)),
        _ => true,
    }
}

/// A sleeping destination can fail the first directory operation. Retry before
/// the commit boundary, checking the path again after each wake-up.
async fn ensure_publish_target(
    cfg: &Config,
    target: &std::path::Path,
    cancel: &AtomicBool,
) -> Result<()> {
    let mut attempts = cfg.wait_ext_drive.clamp(1, 60);
    loop {
        if cancel.load(std::sync::atomic::Ordering::Acquire) {
            return Err(nzbrush_core::error::NzbError::Cancelled);
        }
        let dir = target.to_owned();
        let roots = cfg.effective_root_dirs();
        let (result, retry) = crate::postproc::priority::spawn_blocking(move || {
            let result = nzbrush_core::sorting::assert_within_allowed_roots(&dir, &roots)
                .and_then(|()| std::fs::create_dir_all(&dir).map_err(Into::into));
            let retry = attempts > 1
                && matches!(&result, Err(nzbrush_core::error::NzbError::Io(e))
                    if retry_publish_target(&dir, e.kind()));
            (result, retry)
        })
        .await
        .map_err(|e| nzbrush_core::error::NzbError::Storage(e.to_string()))?;
        if !retry {
            return result;
        }
        attempts -= 1;
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
}

async fn check_destination_space(cfg: &Config, job: &JobRecord) -> Result<()> {
    if cfg.complete_free != 0 {
        let (dir, _) = fs_ops::resolve_job_target_dir(cfg, &job.category);
        nzbrush_core::sorting::assert_within_allowed_roots(&dir, &cfg.effective_root_dirs())?;
        if let Some(msg) = crate::space_warning(&dir, cfg.complete_free, "Completed folder").await {
            return Err(nzbrush_core::error::NzbError::DiskFull(msg));
        }
    }
    Ok(())
}
