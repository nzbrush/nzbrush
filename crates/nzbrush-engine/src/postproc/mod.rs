mod archive_ops;
mod fs_ops;
#[cfg(test)]
mod tests;

pub(crate) use fs_ops::{is_par2_file_path, sanitize_error_paths_for_config};

use archive_ops::{
    collect_rar_candidates, find_archive_entrypoints, needs_pre_unpack_rar_recovery,
    record_extract_password_meta, run_extract_in_blocking, run_nested_par2_verify_and_repair,
    run_rar_recovery_in_dir, NestedPar2Outcome,
};
use fs_ops::{
    append_broken_suffix, collect_damaged_par2_paths, find_par2_files, find_sfv_files,
    list_non_meta_files, move_dir_contents, publish_directory, resolve_job_target_dir,
    stage_file_hardlink_or_copy, unique_dir_path, unique_file_path, verify_sfv_files,
};

use crate::fault::FaultInjector;
use crate::scripts::{run_post_proc_script, PostProcScriptContext};
use nzbrush_core::archive::{
    detect_archive_format, resolve_password_candidates, ArchiveFormat, ExtractOptions,
    ExtractOutcome, ExtractReport,
};
use nzbrush_core::config::{Config, EncryptedArchivePolicy, PostProcessLevel, UnwantedExtAction};
use nzbrush_core::error::{NzbError, Result};
use nzbrush_core::nzb::extract_braced_password;
use nzbrush_core::par2::{
    apply_quick_check_ext_ignore, compute_file_prefix_16k_md5, load_par2_files,
    par2_report_owned_paths, refresh_recovery_slices, repair_par2_set_cancellable,
    safe_par2_target_path, verify_par2_set_phase1_with_threads_cancellable,
    verify_par2_set_phase2_cancellable, verify_par2_set_with_exclusions_and_threads_cancellable,
    verify_par2_set_with_threads_cancellable, Par2RepairReport, Par2Set, Par2VerifyReport,
    StreamingPar2Verifier,
};
use nzbrush_core::rar_recovery::is_rar_rev_file;
use nzbrush_core::sorting::{
    assert_within_allowed_roots, collect_files_recursive, contains_disc_structure,
    plan_file_sort_in_root, run_cleanup_and_checks, select_deobfuscation_target,
    unwrap_single_wrapper_dir,
};
use nzbrush_core::state::{
    JobRecord, JobStatus, PostProcCheckpoint, PostProcCheckpointFile, ScriptLogRecord,
    StageLogEntry, StateStore,
};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

fn path_rel_forward_slash(root: &Path, path: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    let rel_str = rel.to_string_lossy().replace('\\', "/");
    (!rel_str.is_empty()).then_some(rel_str)
}

fn paths_refer_to_same_file(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match (std::fs::metadata(a), std::fs::metadata(b)) {
            (Ok(ma), Ok(mb)) => ma.dev() == mb.dev() && ma.ino() == mb.ino(),
            _ => false,
        }
    }
    #[cfg(not(unix))]
    {
        match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
            (Ok(ca), Ok(cb)) => ca == cb,
            _ => a
                .to_string_lossy()
                .eq_ignore_ascii_case(&b.to_string_lossy()),
        }
    }
}

fn sync_par2_renamed_job_files(
    store: &Arc<StateStore>,
    nzo_id: &str,
    work_dir: &Path,
    vrep: &Par2VerifyReport,
) {
    for f in &vrep.files {
        if f.unsafe_path {
            continue;
        }
        let Some(ref src_path) = f.matched_source_path else {
            continue;
        };
        let Ok(target_path) = safe_par2_target_path(work_dir, &f.filename) else {
            continue;
        };
        if *src_path == target_path || !target_path.is_file() {
            continue;
        }
        let (Some(old_rel), Some(new_rel)) = (
            path_rel_forward_slash(work_dir, src_path),
            path_rel_forward_slash(work_dir, &target_path),
        ) else {
            continue;
        };
        if old_rel == new_rel {
            continue;
        }
        if src_path.exists() && !paths_refer_to_same_file(src_path, &target_path) {
            continue;
        }
        let _ = store.rename_job_file(nzo_id, &old_rel, &new_rel);
    }
}

/// Persist a durable post-processing checkpoint recording the actual on-disk files in
/// `work_dir` alongside their lengths and leading-16 KiB MD5 digests.
async fn persist_postproc_checkpoint(
    store: &Arc<StateStore>,
    nzo_id: &str,
    work_dir: &Path,
    stage: &str,
    verified_ok: bool,
    work_files: &[PathBuf],
) {
    let work_dir_owned = work_dir.to_path_buf();
    let files_owned = work_files.to_vec();
    let stage_owned = stage.to_string();
    let built = tokio::task::spawn_blocking(move || {
        let mut entries = Vec::with_capacity(files_owned.len());
        for path in files_owned {
            let Ok(rel) = path.strip_prefix(&work_dir_owned) else {
                continue;
            };
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            if rel_str.is_empty() {
                continue;
            }
            if let Ok((file_len, prefix_16k_md5)) = compute_file_prefix_16k_md5(&path) {
                entries.push(PostProcCheckpointFile {
                    relative_path: rel_str,
                    file_len,
                    prefix_16k_md5,
                });
            }
        }
        if entries.is_empty() {
            None
        } else {
            Some(PostProcCheckpoint {
                stage: stage_owned,
                verified_ok,
                files: entries,
            })
        }
    })
    .await
    .ok()
    .flatten();

    if let Some(cp) = built {
        let _ = store.save_postproc_checkpoint(nzo_id, &cp);
    }
}

/// Detailed post-processing execution outcome.
#[derive(Debug, Clone)]
pub enum PostProcResult {
    Completed {
        final_dir: PathBuf,
        final_files: Vec<PathBuf>,
        par2_verify: Vec<Par2VerifyReport>,
        par2_repair: Vec<Par2RepairReport>,
        used_direct_unpack: bool,
        stages: Vec<StageLogEntry>,
        script_log: Option<ScriptLogRecord>,
    },
    /// Partial/broken output was published because `keep_broken_archives` is enabled.
    /// Broken/truncated files are marked with `.broken`, `fail_message` is populated,
    /// and post-processing scripts received a non-zero failure status.
    CompletedPartial {
        final_dir: PathBuf,
        final_files: Vec<PathBuf>,
        par2_verify: Vec<Par2VerifyReport>,
        par2_repair: Vec<Par2RepairReport>,
        used_direct_unpack: bool,
        reason: String,
        stages: Vec<StageLogEntry>,
        script_log: Option<ScriptLogRecord>,
    },
    /// Job paused awaiting user action (e.g. password needed or unwanted ext pause or disk full).
    Paused {
        reason: String,
        stages: Vec<StageLogEntry>,
    },
    Failed {
        reason: String,
        stages: Vec<StageLogEntry>,
        script_log: Option<ScriptLogRecord>,
    },
}

/// Summary of an on-demand PAR2 recovery volume fetch pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Par2RecoveryFetchReport {
    /// Recovery volumes finalized completely (all segments verified and assembled).
    pub complete_volumes: usize,
    /// Recovery volumes only partially written to disk (missing/430 segments).
    pub partial_volumes: usize,
    /// Recovery volumes attempted that produced no usable bytes on disk.
    pub failed_volumes: usize,
    /// Total decoded bytes written across fetched recovery volumes.
    pub bytes_downloaded: u64,
}

impl Par2RecoveryFetchReport {
    /// Returns true if at least one complete or partial recovery volume file landed on disk.
    pub fn has_disk_volumes(&self) -> bool {
        self.complete_volumes > 0 || self.partial_volumes > 0
    }

    /// Returns total recovery volumes attempted in this pass.
    pub fn attempted_volumes(&self) -> usize {
        self.complete_volumes
            .saturating_add(self.partial_volumes)
            .saturating_add(self.failed_volumes)
    }
}

pub(crate) fn format_par2_recovery_fetch_action(
    report: &Par2RecoveryFetchReport,
    added_recovery_blocks: usize,
) -> String {
    let mut parts = vec![format!("{} complete volume(s)", report.complete_volumes)];
    if report.partial_volumes > 0 {
        parts.push(format!(
            "{} partial volume(s) on disk",
            report.partial_volumes
        ));
    }
    if report.failed_volumes > 0 {
        parts.push(format!("{} failed volume(s)", report.failed_volumes));
    }
    format!(
        "PAR2 recovery fetch: {} ({} usable recovery block(s) added)",
        parts.join(", "),
        added_recovery_blocks
    )
}

/// Callback interface allowing post-processing to request extra PAR2 recovery volumes on demand.
#[allow(async_fn_in_trait)]
pub trait Par2VolumeFetcher {
    /// Fetch up to `needed_slices` worth of undownloaded PAR2 recovery volumes belonging to `target_set_id`.
    async fn fetch_recovery_volumes(
        &self,
        target_set_id: [u8; 16],
        needed_slices: usize,
    ) -> Result<Par2RecoveryFetchReport>;
}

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
    let mut stages: Vec<StageLogEntry> = Vec::new();
    let mut par2_verify_reports = Vec::new();
    let mut par2_repair_reports = Vec::new();
    let mut verified_ok = false;
    let mut outer_rar_recovery_attempted = false;
    let mut had_rar_repair = false;
    let mut partial_broken_reasons: Vec<String> = Vec::new();
    let mut partial_broken_pp_status: i32 = 0;
    let mut broken_output_files: HashSet<PathBuf> = HashSet::new();
    let mut script_ctx = PostProcScriptContext {
        download_time,
        download_duration_ms,
        bytes_tried,
        ..Default::default()
    };

    // Step 1: Verification & Repair (Level >= 1)
    if job.pp_level.as_i32() >= PostProcessLevel::Repair.as_i32() {
        let mut verify_actions = Vec::new();
        let par2_paths = find_par2_files(&job.work_dir)?;

        if !par2_paths.is_empty() {
            let mut sets = tokio::task::spawn_blocking(move || load_par2_files(&par2_paths))
                .await
                .map_err(|je| NzbError::Par2(format!("PAR2 loader worker panicked: {je}")))??;
            let mut set_ids: Vec<[u8; 16]> = sets.keys().copied().collect();
            set_ids.sort();

            let full_md5 = cfg.par2_full_md5_verify;
            let multi_set = set_ids.len() > 1;

            // For multi-set jobs, run Phase 1 across ALL sets first so we know which canonical
            // files are already owned by other sets and never scan them during Phase 2.
            let mut prepared_sets: Vec<([u8; 16], Par2Set, Par2VerifyReport)> =
                Vec::with_capacity(set_ids.len());
            let mut owned_by_set: HashMap<[u8; 16], Vec<PathBuf>> = HashMap::new();

            let par2_verify_threads = cfg.par2_threads;
            if multi_set {
                for &sid in &set_ids {
                    if cancel.load(Ordering::Relaxed) {
                        return Err(NzbError::Cancelled);
                    }
                    let set = sets.remove(&sid).unwrap();
                    let work_dir_v = job.work_dir.clone();
                    let sv_v = streaming_par2.clone();
                    let cancel_v = Arc::clone(&cancel);
                    let (set, vrep) = tokio::task::spawn_blocking(move || {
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
                    let owned = par2_report_owned_paths(&job.work_dir, &vrep);
                    if !owned.is_empty() {
                        owned_by_set.insert(sid, owned);
                    }
                    prepared_sets.push((sid, set, vrep));
                }
            } else {
                for &sid in &set_ids {
                    if cancel.load(Ordering::Relaxed) {
                        return Err(NzbError::Cancelled);
                    }
                    let set = sets.remove(&sid).unwrap();
                    let work_dir_v = job.work_dir.clone();
                    let sv_v = streaming_par2.clone();
                    let cancel_v = Arc::clone(&cancel);
                    let (set, vrep) = tokio::task::spawn_blocking(move || {
                        let vrep = verify_par2_set_with_threads_cancellable(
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
                    prepared_sets.push((sid, set, vrep));
                }
            }

            let mut all_sets_ok = true;
            let mut any_recovery_fetched = false;
            for (sid, mut set, mut vrep) in prepared_sets {
                if cancel.load(Ordering::Relaxed) {
                    return Err(NzbError::Cancelled);
                }
                if multi_set && vrep.needs_repair {
                    let mut exclude_extra: HashSet<PathBuf> = HashSet::new();
                    for (other_sid, paths) in &owned_by_set {
                        if *other_sid != sid {
                            exclude_extra.extend(paths.iter().cloned());
                        }
                    }
                    let work_dir_v = job.work_dir.clone();
                    let cancel_v = Arc::clone(&cancel);
                    let (s2, v2) = tokio::task::spawn_blocking(move || {
                        verify_par2_set_phase2_cancellable(
                            &set,
                            &work_dir_v,
                            &mut vrep,
                            &exclude_extra,
                            Some(&cancel_v),
                        )?;
                        Ok::<_, NzbError>((set, vrep))
                    })
                    .await
                    .map_err(|je| {
                        NzbError::Par2(format!("PAR2 Phase 2 worker panicked: {je}"))
                    })??;
                    set = s2;
                    vrep = v2;
                }
                verify_actions.push(format!(
                    "PAR2 set {}: {}/{} slices valid (reread={}B)",
                    &vrep.set_id[..8],
                    vrep.valid_slices,
                    vrep.total_slices,
                    vrep.disk_reread_bytes
                ));

                if let Some(ignored_res) =
                    apply_quick_check_ext_ignore(&mut vrep, &cfg.quick_check_ext_ignore)
                {
                    let suffix = if ignored_res.non_ignored_needs_reconstruction {
                        "renaming/realigning intact non-ignored files"
                    } else {
                        "all non-ignored files intact, skipping repair"
                    };
                    verify_actions.push(format!(
                        "PAR2 set {}: skipped {} missing/damaged ignored file(s) ({}) via quick_check_ext_ignore; {}",
                        &vrep.set_id[..8],
                        ignored_res.skipped_files.len(),
                        ignored_res.skipped_files.join(", "),
                        suffix
                    ));
                }

                if vrep.needs_repair {
                    let has_unsafe_entries = vrep.files.iter().any(|f| f.unsafe_path);
                    // If an earlier set in this multi-set job already fetched extra `.par2` volumes
                    // into `work_dir`, merge any recovery slices for `sid` on disk BEFORE fetching more.
                    if !vrep.repairable && !has_unsafe_entries && any_recovery_fetched {
                        let work_dir_r = job.work_dir.clone();
                        let (refreshed_set, refreshed_vrep) =
                            tokio::task::spawn_blocking(move || {
                                let _ = refresh_recovery_slices(&mut set, &mut vrep, &work_dir_r)?;
                                Ok::<_, NzbError>((set, vrep))
                            })
                            .await
                            .map_err(|je| {
                                NzbError::Par2(format!("PAR2 refresh worker panicked: {je}"))
                            })??;
                        set = refreshed_set;
                        vrep = refreshed_vrep;
                    }

                    // On-demand recovery volume fetch if we don't have enough recovery blocks yet
                    if !vrep.repairable && !has_unsafe_entries {
                        let shortage = vrep
                            .missing_or_damaged_slices
                            .saturating_sub(vrep.available_recovery_slices);
                        let fetch_report = fetcher.fetch_recovery_volumes(sid, shortage).await?;
                        if fetch_report.bytes_downloaded > 0 {
                            job.bytes_downloaded = job
                                .bytes_downloaded
                                .saturating_add(fetch_report.bytes_downloaded);
                            script_ctx.bytes_tried = script_ctx
                                .bytes_tried
                                .saturating_add(fetch_report.bytes_downloaded);
                        }
                        let mut added_recovery_blocks = 0usize;
                        if fetch_report.has_disk_volumes() {
                            any_recovery_fetched = true;
                            // Merge newly fetched recovery slices directly into `set` & `vrep`
                            // without re-reading any data files from disk!
                            let work_dir_r = job.work_dir.clone();
                            let (refreshed_set, refreshed_vrep, added) =
                                tokio::task::spawn_blocking(move || {
                                    let added =
                                        refresh_recovery_slices(&mut set, &mut vrep, &work_dir_r)?;
                                    Ok::<_, NzbError>((set, vrep, added))
                                })
                                .await
                                .map_err(|je| {
                                    NzbError::Par2(format!("PAR2 refresh worker panicked: {je}"))
                                })??;
                            set = refreshed_set;
                            vrep = refreshed_vrep;
                            added_recovery_blocks = added;
                        }
                        if fetch_report.attempted_volumes() > 0 {
                            verify_actions.push(format_par2_recovery_fetch_action(
                                &fetch_report,
                                added_recovery_blocks,
                            ));
                        }
                    }

                    if cancel.load(Ordering::Relaxed) {
                        return Err(NzbError::Cancelled);
                    }

                    // If PAR2 alone does not have enough recovery blocks, try RAR Recovery Record / `.rev`
                    // volumes when RAR candidates or `.rev` files are present, then re-verify PAR2.
                    if !vrep.repairable && !outer_rar_recovery_attempted {
                        let work_files_rr = list_non_meta_files(&job.work_dir)?;
                        let rar_cands = collect_rar_candidates(&work_files_rr);
                        let has_rev = work_files_rr.iter().any(|p| is_rar_rev_file(p));
                        if has_rev || !rar_cands.is_empty() {
                            outer_rar_recovery_attempted = true;
                            if job.status != JobStatus::Repairing {
                                job.status = JobStatus::Repairing;
                                let _ = store.update_job(job);
                            }
                            let rrep =
                                run_rar_recovery_in_dir(&job.work_dir, rar_cands, &cancel).await?;
                            if rrep.did_repair() {
                                had_rar_repair = true;
                                for act in &rrep.actions {
                                    verify_actions.push(sanitize_error_paths_for_config(act, cfg));
                                }
                                let mut exclude_extra: HashSet<PathBuf> = HashSet::new();
                                for (other_sid, paths) in &owned_by_set {
                                    if *other_sid != sid {
                                        exclude_extra.extend(paths.iter().cloned());
                                    }
                                }
                                let work_dir_v2 = job.work_dir.clone();
                                let cancel_v2 = Arc::clone(&cancel);
                                let (re_set, re_vrep) = tokio::task::spawn_blocking(move || {
                                    let rv =
                                        verify_par2_set_with_exclusions_and_threads_cancellable(
                                            &set,
                                            &work_dir_v2,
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
                                    NzbError::Par2(format!("PAR2 verify worker panicked: {je}"))
                                })??;
                                set = re_set;
                                vrep = re_vrep;
                                verify_actions.push(format!(
                                    "PAR2 re-verify after RAR recovery ({}): {}/{} slices valid",
                                    &vrep.set_id[..8],
                                    vrep.valid_slices,
                                    vrep.total_slices
                                ));
                                if let Some(ignored_res) = apply_quick_check_ext_ignore(
                                    &mut vrep,
                                    &cfg.quick_check_ext_ignore,
                                ) {
                                    let suffix = if ignored_res.non_ignored_needs_reconstruction {
                                        "renaming/realigning intact non-ignored files"
                                    } else {
                                        "all non-ignored files intact, skipping repair"
                                    };
                                    verify_actions.push(format!(
                                        "PAR2 set {}: skipped {} missing/damaged ignored file(s) ({}) via quick_check_ext_ignore; {}",
                                        &vrep.set_id[..8],
                                        ignored_res.skipped_files.len(),
                                        ignored_res.skipped_files.join(", "),
                                        suffix
                                    ));
                                }
                            }
                        }
                    }

                    if !vrep.needs_repair {
                        par2_verify_reports.push(vrep);
                        all_sets_ok &= true;
                        continue;
                    }

                    if !vrep.repairable {
                        let unsafe_names: Vec<&str> = vrep
                            .files
                            .iter()
                            .filter(|f| f.unsafe_path)
                            .map(|f| f.filename.as_str())
                            .collect();
                        let msg = if !unsafe_names.is_empty() {
                            format!(
                                "PAR2 verification failed for set {}: unrepresentable filename(s): {:?}",
                                &vrep.set_id[..8],
                                unsafe_names
                            )
                        } else {
                            format!(
                                "PAR2 repair failed for set {}: need {} blocks, only {} available",
                                &vrep.set_id[..8],
                                vrep.missing_or_damaged_slices,
                                vrep.available_recovery_slices
                            )
                        };
                        if cfg.keep_broken_archives {
                            let warn_msg = format!("{msg}; continuing due to keep_broken_archives");
                            verify_actions.push(warn_msg.clone());
                            let _ = store.record_warning("WARNING", &warn_msg);
                            partial_broken_reasons.push(msg);
                            partial_broken_pp_status |= 1;
                            collect_damaged_par2_paths(
                                &job.work_dir,
                                &vrep,
                                &mut broken_output_files,
                            );
                            par2_verify_reports.push(vrep);
                            all_sets_ok = false;
                            continue;
                        }
                        verify_actions.push(msg.clone());
                        stages.push(StageLogEntry {
                            name: "Repair".into(),
                            actions: verify_actions,
                        });
                        par2_verify_reports.push(vrep);
                        job.fail_message = msg.clone();
                        let script_log = maybe_run_pp_script(
                            cfg,
                            job,
                            &job.work_dir,
                            1,
                            false,
                            &[],
                            primary_group,
                            &script_ctx,
                            faults,
                        )
                        .await;
                        return Ok(PostProcResult::Failed {
                            reason: msg,
                            stages,
                            script_log,
                        });
                    }

                    if job.status != JobStatus::Repairing {
                        job.status = JobStatus::Repairing;
                        let _ = store.update_job(job);
                    }
                    let work_dir_rep = job.work_dir.clone();
                    let par2_inplace = cfg.par2_inplace;
                    let par2_threads = cfg.par2_threads;
                    let par2_memory_mb = cfg.par2_memory_mb;
                    let cancel_rep = Arc::clone(&cancel);
                    let (repaired_vrep, rrep) = tokio::task::spawn_blocking(move || {
                        let rrep = repair_par2_set_cancellable(
                            &set,
                            &work_dir_rep,
                            &vrep,
                            par2_inplace,
                            par2_threads,
                            par2_memory_mb,
                            Some(&cancel_rep),
                        )?;
                        Ok::<_, NzbError>((vrep, rrep))
                    })
                    .await
                    .map_err(|je| NzbError::Par2(format!("PAR2 repair worker panicked: {je}")))??;
                    vrep = repaired_vrep;
                    if rrep.verified_after_repair {
                        sync_par2_renamed_job_files(store, &job.nzo_id, &job.work_dir, &vrep);
                    }
                    let total_read_bytes =
                        vrep.disk_reread_bytes.saturating_add(rrep.disk_read_bytes);
                    if rrep.repaired_slices == 0 && !rrep.repaired_files.is_empty() {
                        verify_actions.push(format!(
                            "Reconstructed/realigned {:?} (0 recovery slices needed, repair_read={}B, total_reread={}B)",
                            rrep.repaired_files,
                            rrep.disk_read_bytes,
                            total_read_bytes
                        ));
                    } else {
                        verify_actions.push(format!(
                            "Repaired {} slice(s) in-place={} across {:?} (repair_read={}B, total_reread={}B)",
                            rrep.repaired_slices,
                            rrep.in_place,
                            rrep.repaired_files,
                            rrep.disk_read_bytes,
                            total_read_bytes
                        ));
                    }
                    par2_repair_reports.push(rrep);
                }

                par2_verify_reports.push(vrep);
                all_sets_ok &= true;
            }
            verified_ok = all_sets_ok;
            stages.push(StageLogEntry {
                name: "Repair".into(),
                actions: verify_actions,
            });
        } else if cfg.sfv_check {
            // SFV fallback when no PAR2 files are present
            let sfv_files = find_sfv_files(&job.work_dir)?;
            if !sfv_files.is_empty() {
                let work_dir_sfv = job.work_dir.clone();
                let sfv_res = tokio::task::spawn_blocking(move || {
                    verify_sfv_files(&work_dir_sfv, &sfv_files)
                })
                .await
                .map_err(|je| NzbError::Par2(format!("SFV worker panicked: {je}")))?;
                match sfv_res {
                    Ok(count) => {
                        verified_ok = true;
                        verify_actions.push(format!("SFV verified {count} file(s)"));
                        stages.push(StageLogEntry {
                            name: "Verify".into(),
                            actions: verify_actions,
                        });
                    }
                    Err(e) => {
                        let reason = sanitize_error_paths_for_config(
                            &format!("SFV verification failed: {e}"),
                            cfg,
                        );
                        verify_actions.push(reason.clone());
                        stages.push(StageLogEntry {
                            name: "Verify".into(),
                            actions: verify_actions,
                        });
                        job.fail_message = reason.clone();
                        let script_log = maybe_run_pp_script(
                            cfg,
                            job,
                            &job.work_dir,
                            1,
                            false,
                            &[],
                            primary_group,
                            &script_ctx,
                            faults,
                        )
                        .await;
                        return Ok(PostProcResult::Failed {
                            reason,
                            stages,
                            script_log,
                        });
                    }
                }
            }
        }
    }

    // Check `only_process_verified` switch
    let skip_unpack = cfg.only_process_verified
        && !verified_ok
        && job.pp_level.as_i32() >= PostProcessLevel::Unpack.as_i32();

    // Step 2: Unpack (Level >= 2)
    let unpack_staging = job.work_dir.join(format!("_UNPACK_{}", job.nzo_id));
    let mut used_direct_unpack = false;
    let mut archive_source_files: HashSet<PathBuf> = HashSet::new();
    let mut extracted_any = false;

    if !skip_unpack && job.pp_level.as_i32() >= PostProcessLevel::Unpack.as_i32() {
        if job.status != JobStatus::Unpacking {
            job.status = JobStatus::Unpacking;
            let _ = store.update_job(job);
        }
        let mut unpack_actions = Vec::new();
        let name_pw = extract_braced_password(&job.name).or_else(|| {
            job.source
                .original_filename
                .as_deref()
                .and_then(extract_braced_password)
        });
        let passwords = resolve_password_candidates(
            job.password.as_deref(),
            name_pw.as_deref(),
            None, // NZB meta password already populated into job.password if not overridden
            indexer_header_pw,
            cfg.password_file.as_deref(),
        );

        let had_repair = !par2_repair_reports.is_empty() || had_rar_repair;
        // Reuse Direct Unpack results ONLY if no PAR2 repair occurred and Direct Unpack succeeded cleanly
        if !had_repair {
            if let Some(du_rep) = direct_unpack_report {
                used_direct_unpack = true;
                extracted_any = true;
                record_extract_password_meta(
                    &du_rep,
                    &passwords,
                    job.password.as_deref(),
                    &mut script_ctx,
                );
                for src in &du_rep.source_volumes {
                    archive_source_files.insert(src.clone());
                }
                unpack_actions.push(format!(
                    "Direct Unpack completed ({} file(s) extracted)",
                    du_rep.extracted_files.len()
                ));
                if du_rep.collision_renames > 0 {
                    unpack_actions.push(format!(
                        "Renamed {} colliding archive member(s)",
                        du_rep.collision_renames
                    ));
                }
            }
        } else if direct_unpack_report.is_some() {
            // Clean up any stale _UNPACK_ from pre-repair Direct Unpack
            if unpack_staging.exists() {
                if let Err(e) = std::fs::remove_dir_all(&unpack_staging) {
                    let warn_msg = sanitize_error_paths_for_config(
                        &format!("Failed to clean pre-repair unpack staging directory: {e}"),
                        cfg,
                    );
                    unpack_actions.push(warn_msg.clone());
                    let _ = store.record_warning("WARNING", &warn_msg);
                }
            }
            unpack_actions.push("Fell back from Direct Unpack after PAR2 repair".into());
        }

        if !used_direct_unpack {
            // Clear any stale `_UNPACK_` staging directory left behind by a prior crashed or
            // interrupted run so `create_new` extraction never collides with stale partial files.
            if unpack_staging.exists() {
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
            let mut first_archives = find_archive_entrypoints(&work_files);

            // Pre-unpack RAR recovery when `.rev` volumes can reconstruct a missing first volume
            // or a `.rar` volume has a corrupted header signature repairable via embedded RR / `.rev`.
            if !outer_rar_recovery_attempted
                && needs_pre_unpack_rar_recovery(&work_files, &first_archives)
            {
                outer_rar_recovery_attempted = true;
                let rar_cands = collect_rar_candidates(&work_files);
                if job.status != JobStatus::Repairing {
                    job.status = JobStatus::Repairing;
                    let _ = store.update_job(job);
                }
                let rrep = run_rar_recovery_in_dir(&job.work_dir, rar_cands, &cancel).await?;
                if rrep.did_repair() {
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
                    work_files = list_non_meta_files(&job.work_dir)?;
                    first_archives = find_archive_entrypoints(&work_files);
                }
                if job.status != JobStatus::Unpacking {
                    job.status = JobStatus::Unpacking;
                    let _ = store.update_job(job);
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
                std::fs::create_dir_all(&unpack_staging)?;
                for arch in first_archives {
                    if cancel.load(Ordering::Relaxed) {
                        let _ = std::fs::remove_dir_all(&unpack_staging);
                        return Err(NzbError::Cancelled);
                    }
                    let is_rar = matches!(
                        detect_archive_format(&arch),
                        Some(ArchiveFormat::Rar4 | ArchiveFormat::Rar5)
                    );
                    let extract_opts = ExtractOptions {
                        flat: cfg.flat_unpack,
                        keep_broken: cfg.keep_broken_archives,
                    };
                    let mut outcome = match run_extract_in_blocking(
                        &arch,
                        &work_files,
                        &unpack_staging,
                        extract_opts,
                        &passwords,
                        &cancel,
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

                    // On RAR corruption or partial extraction, attempt RAR Recovery Record / `.rev` repair once
                    // before failing or settling for partial output.
                    if is_rar
                        && !outer_rar_recovery_attempted
                        && matches!(
                            outcome,
                            ExtractOutcome::Corrupt(_) | ExtractOutcome::PartialCorrupt { .. }
                        )
                    {
                        outer_rar_recovery_attempted = true;
                        let rar_cands = collect_rar_candidates(&work_files);
                        if job.status != JobStatus::Repairing {
                            job.status = JobStatus::Repairing;
                            let _ = store.update_job(job);
                        }
                        let rrep = match run_rar_recovery_in_dir(&job.work_dir, rar_cands, &cancel)
                            .await
                        {
                            Ok(r) => r,
                            Err(NzbError::Cancelled) => {
                                let _ = std::fs::remove_dir_all(&unpack_staging);
                                return Err(NzbError::Cancelled);
                            }
                            Err(e) => return Err(e),
                        };
                        if job.status != JobStatus::Unpacking {
                            job.status = JobStatus::Unpacking;
                            let _ = store.update_job(job);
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
                                .map(|a| sanitize_error_paths_for_config(a, cfg))
                                .collect();
                            unpack_actions.extend(sanitized.iter().cloned());
                            stages.push(StageLogEntry {
                                name: "Repair".into(),
                                actions: sanitized,
                            });
                            work_files = list_non_meta_files(&job.work_dir)?;
                            outcome = match run_extract_in_blocking(
                                &arch,
                                &work_files,
                                &unpack_staging,
                                extract_opts,
                                &passwords,
                                &cancel,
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

                    match outcome {
                        ExtractOutcome::Success(rep) => {
                            extracted_any = true;
                            record_extract_password_meta(
                                &rep,
                                &passwords,
                                job.password.as_deref(),
                                &mut script_ctx,
                            );
                            for src in &rep.source_volumes {
                                archive_source_files.insert(src.clone());
                            }
                            unpack_actions.push(format!(
                                "Unpacked {:?}: {} file(s) (pw_source={:?})",
                                rep.format,
                                rep.extracted_files.len(),
                                rep.used_password_source
                            ));
                            if rep.collision_renames > 0 {
                                unpack_actions.push(format!(
                                    "Renamed {} colliding archive member(s)",
                                    rep.collision_renames
                                ));
                            }
                        }
                        ExtractOutcome::PartialCorrupt { report, reason } => {
                            extracted_any = true;
                            record_extract_password_meta(
                                &report,
                                &passwords,
                                job.password.as_deref(),
                                &mut script_ctx,
                            );
                            for src in &report.source_volumes {
                                archive_source_files.insert(src.clone());
                            }
                            for cf in &report.corrupt_files {
                                broken_output_files.insert(cf.clone());
                            }
                            let clean_reason = sanitize_error_paths_for_config(&reason, cfg);
                            let warn_msg = format!(
                                "Unpack partial (keep_broken): {clean_reason}; retained {} file(s) ({} marked broken)",
                                report.extracted_files.len(),
                                report.corrupt_files.len()
                            );
                            partial_broken_reasons.push(clean_reason);
                            partial_broken_pp_status |= 2;
                            unpack_actions.push(warn_msg.clone());
                            if report.collision_renames > 0 {
                                unpack_actions.push(format!(
                                    "Renamed {} colliding archive member(s)",
                                    report.collision_renames
                                ));
                            }
                            let _ = store.record_warning("WARNING", &warn_msg);
                        }
                        ExtractOutcome::WrongPassword { .. } => {
                            let _ = std::fs::remove_dir_all(&unpack_staging);
                            script_ctx.encrypted = true;
                            let msg = if passwords.is_empty() {
                                "Unpacking failed, archive requires a password".to_string()
                            } else {
                                let sources: Vec<&str> =
                                    passwords.iter().map(|c| c.source.as_str()).collect();
                                format!(
                                    "Unpacking failed: decryption or integrity check failed (tried password sources: {})",
                                    sources.join(", ")
                                )
                            };
                            unpack_actions.push(msg.clone());
                            stages.push(StageLogEntry {
                                name: "Unpack".into(),
                                actions: unpack_actions,
                            });
                            return match cfg.pause_on_pwrar {
                                EncryptedArchivePolicy::Pause => Ok(PostProcResult::Paused {
                                    reason: msg,
                                    stages,
                                }),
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
                                        &script_ctx,
                                        faults,
                                    )
                                    .await;
                                    Ok(PostProcResult::Failed {
                                        reason: msg,
                                        stages,
                                        script_log,
                                    })
                                }
                            };
                        }
                        ExtractOutcome::Corrupt(err) => {
                            let _ = std::fs::remove_dir_all(&unpack_staging);
                            let msg = sanitize_error_paths_for_config(
                                &format!("Unpack failed: {err}"),
                                cfg,
                            );
                            unpack_actions.push(msg.clone());
                            stages.push(StageLogEntry {
                                name: "Unpack".into(),
                                actions: unpack_actions,
                            });
                            job.fail_message = msg.clone();
                            let script_log = maybe_run_pp_script(
                                cfg,
                                job,
                                &job.work_dir,
                                2,
                                false,
                                &[],
                                primary_group,
                                &script_ctx,
                                faults,
                            )
                            .await;
                            return Ok(PostProcResult::Failed {
                                reason: msg,
                                stages,
                                script_log,
                            });
                        }
                    }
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
                &mut processed_inner_par2_sets,
                &mut par2_verify_reports,
                &mut par2_repair_reports,
                &mut stages,
                &mut partial_broken_reasons,
                &mut partial_broken_pp_status,
                &mut broken_output_files,
                &cancel,
            )
            .await
            {
                Ok(NestedPar2Outcome::Ok) => {}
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
                        &script_ctx,
                        faults,
                    )
                    .await;
                    return Ok(PostProcResult::Failed {
                        reason: msg,
                        stages,
                        script_log,
                    });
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
                    let dir_eps = find_archive_entrypoints(&dir_files);
                    if needs_pre_unpack_rar_recovery(&dir_files, &dir_eps) {
                        rar_recovery_attempted_dirs.insert(ndir.clone());
                        let rar_cands = collect_rar_candidates(&dir_files);
                        let rrep = match run_rar_recovery_in_dir(&ndir, rar_cands, &cancel).await {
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

                let nested: Vec<PathBuf> = find_archive_entrypoints(&inner_files)
                    .into_iter()
                    .filter(|p| attempted_nested.insert(p.clone()))
                    .collect();
                if nested.is_empty() {
                    break;
                }
                let mut unpacked_round = false;
                for arch in nested {
                    if cancel.load(Ordering::Relaxed) {
                        let _ = std::fs::remove_dir_all(&unpack_staging);
                        return Err(NzbError::Cancelled);
                    }
                    let parent = arch.parent().unwrap_or(&unpack_staging).to_path_buf();
                    let is_rar = matches!(
                        detect_archive_format(&arch),
                        Some(ArchiveFormat::Rar4 | ArchiveFormat::Rar5)
                    );
                    let extract_opts = ExtractOptions {
                        flat: cfg.flat_unpack,
                        keep_broken: cfg.keep_broken_archives,
                    };
                    let mut outcome = match run_extract_in_blocking(
                        &arch,
                        &inner_files,
                        &parent,
                        extract_opts,
                        &passwords,
                        &cancel,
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
                        let rrep = match run_rar_recovery_in_dir(&parent, rar_cands, &cancel).await
                        {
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
                                &cancel,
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

                    match outcome {
                        ExtractOutcome::Success(rep) => {
                            unpacked_round = true;
                            for src in &rep.source_volumes {
                                let _ = std::fs::remove_file(src);
                            }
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
                            unpacked_round = true;
                            for src in &report.source_volumes {
                                let _ = std::fs::remove_file(src);
                            }
                            for cf in &report.corrupt_files {
                                broken_output_files.insert(cf.clone());
                            }
                            let clean_reason = sanitize_error_paths_for_config(&reason, cfg);
                            let warn_msg = format!(
                                "Recursive unpack depth {} partial (keep_broken): {clean_reason}; retained {} file(s) ({} marked broken)",
                                depth + 1,
                                report.extracted_files.len(),
                                report.corrupt_files.len()
                            );
                            partial_broken_reasons.push(clean_reason);
                            partial_broken_pp_status |= 2;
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
                            let warn_msg = format!(
                                "Recursive unpack depth {} corrupt (keep_broken): {clean_err}",
                                depth + 1
                            );
                            partial_broken_reasons.push(clean_err);
                            partial_broken_pp_status |= 2;
                            broken_output_files.insert(arch.clone());
                            unpack_actions.push(warn_msg.clone());
                            let _ = store.record_warning("WARNING", &warn_msg);
                        }
                        ExtractOutcome::WrongPassword { .. } => {
                            let _ = std::fs::remove_dir_all(&unpack_staging);
                            script_ctx.encrypted = true;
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
                                    Ok(PostProcResult::Paused {
                                        reason: msg,
                                        stages,
                                    })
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
                                        &script_ctx,
                                        faults,
                                    )
                                    .await;
                                    Ok(PostProcResult::Failed {
                                        reason: msg,
                                        stages,
                                        script_log,
                                    })
                                }
                            };
                        }
                        ExtractOutcome::Corrupt(err) => {
                            let _ = std::fs::remove_dir_all(&unpack_staging);
                            let clean_err = sanitize_error_paths_for_config(&err, cfg);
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
                                &script_ctx,
                                faults,
                            )
                            .await;
                            return Ok(PostProcResult::Failed {
                                reason,
                                stages,
                                script_log,
                            });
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
                    &mut processed_inner_par2_sets,
                    &mut par2_verify_reports,
                    &mut par2_repair_reports,
                    &mut stages,
                    &mut partial_broken_reasons,
                    &mut partial_broken_pp_status,
                    &mut broken_output_files,
                    &cancel,
                )
                .await
                {
                    Ok(NestedPar2Outcome::Ok) => {}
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
                            &script_ctx,
                            faults,
                        )
                        .await;
                        return Ok(PostProcResult::Failed {
                            reason: msg,
                            stages,
                            script_log,
                        });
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

    // Step 3: Assemble staging output directory (respecting Level 2 keep archives vs Level 3 delete archives/par2)
    let publish_staging = job.work_dir.join(format!("_PUBLISH_{}", job.nzo_id));
    if publish_staging.exists() {
        let _ = std::fs::remove_dir_all(&publish_staging);
    }
    std::fs::create_dir_all(&publish_staging)?;

    // Gather files to publish alongside their source root so relative subdirectory structure
    // is preserved whenever `flat_unpack == false`.
    let mut candidate_files: Vec<(PathBuf, PathBuf)> = Vec::new();
    if extracted_any && unpack_staging.exists() {
        for f in collect_files_recursive(&unpack_staging)? {
            if job.pp_level.as_i32() >= PostProcessLevel::Unpack.as_i32() && is_rar_rev_file(&f) {
                continue;
            }
            candidate_files.push((unpack_staging.clone(), f));
        }
    }

    let work_files = list_non_meta_files(&job.work_dir)?;
    for f in work_files {
        let is_par2 = fs_ops::is_par2_file_path(&f);
        let is_rev = is_rar_rev_file(&f);
        let is_archive = archive_source_files.contains(&f);

        if job.pp_level == PostProcessLevel::Delete {
            if is_par2 || is_rev || is_archive {
                continue;
            }
        } else if job.pp_level == PostProcessLevel::Unpack {
            // Keep source archives in Level 2
            if is_par2 || is_rev {
                continue;
            }
        }
        candidate_files.push((job.work_dir.clone(), f));
    }

    // Unwrap redundant single top-level wrapper directory (e.g. `Release.Name/ep.bin` -> `ep.bin`,
    // `Film/VIDEO_TS/...` -> `VIDEO_TS/...`) when `!cfg.flat_unpack`.
    if !cfg.flat_unpack {
        unwrap_single_wrapper_dir(&mut candidate_files);
    }

    // Detect DVD/Blu-ray disc trees (`BDMV`, `VIDEO_TS`, `CERTIFICATE`, etc.) and pick at most
    // one job-level deobfuscation target so disc trees and multi-file obfuscated packs stay intact
    // while single-payload releases (even inside subdirectories) are cleanly renamed.
    let skip_deobfuscate =
        (extracted_any && unpack_staging.exists() && contains_disc_structure(&unpack_staging))
            || contains_disc_structure(&job.work_dir);
    let deobf_target =
        select_deobfuscation_target(&job.name, &candidate_files, skip_deobfuscate, cfg);

    // Apply Sorting, Deobfuscation & Magic-byte extension recovery
    let mut staged_files = Vec::new();
    for (root_dir, src) in candidate_files {
        if !src.is_file() {
            continue;
        }
        let fsize = std::fs::metadata(&src).map(|m| m.len()).unwrap_or(0);
        let allow_deobf = deobf_target.as_deref() == Some(src.as_path());
        let plan = plan_file_sort_in_root(
            &job.name,
            &job.category,
            Some(&root_dir),
            &src,
            fsize,
            skip_deobfuscate,
            Some(allow_deobf),
            cfg,
        );
        let rel_out = if broken_output_files.contains(&src) {
            append_broken_suffix(&plan.relative_output_path)
        } else {
            plan.relative_output_path
        };
        let dest = unique_file_path(&publish_staging.join(&rel_out));
        if let Some(p) = dest.parent() {
            std::fs::create_dir_all(p)?;
        }
        stage_file_hardlink_or_copy(&src, &dest)?;
        staged_files.push(dest);
    }

    // Step 4: Cleanup & Unwanted Extensions Check on Final Files
    let cleanup = run_cleanup_and_checks(&publish_staging, cfg)?;
    if !cleanup.removed_files.is_empty() || !cleanup.errors.is_empty() {
        stages.push(StageLogEntry {
            name: "Cleanup".into(),
            actions: vec![format!(
                "Removed {} file(s), retained {}, errors {}",
                cleanup.removed_files.len(),
                cleanup.retained_files.len(),
                cleanup.errors.len()
            )],
        });
    }

    if !cleanup.unwanted_matches.is_empty() {
        let names: Vec<String> = cleanup
            .unwanted_matches
            .iter()
            .filter_map(|p| p.file_name().map(|s| s.to_string_lossy().into_owned()))
            .collect();
        let msg = format!(
            "Unwanted extension detected in final files: {}",
            names.join(", ")
        );
        match cfg.unwanted_extensions_mode {
            UnwantedExtAction::Pause => {
                let _ = std::fs::remove_dir_all(&publish_staging);
                if let Ok(files) = list_non_meta_files(&job.work_dir) {
                    if !files.is_empty() {
                        persist_postproc_checkpoint(
                            store,
                            &job.nzo_id,
                            &job.work_dir,
                            "cleanup",
                            verified_ok,
                            &files,
                        )
                        .await;
                    }
                }
                return Ok(PostProcResult::Paused {
                    reason: msg,
                    stages,
                });
            }
            UnwantedExtAction::Fail => {
                let _ = std::fs::remove_dir_all(&publish_staging);
                script_ctx.unwanted_ext = true;
                job.fail_message = msg.clone();
                let script_log = maybe_run_pp_script(
                    cfg,
                    job,
                    &job.work_dir,
                    3,
                    false,
                    &[],
                    primary_group,
                    &script_ctx,
                    faults,
                )
                .await;
                return Ok(PostProcResult::Failed {
                    reason: msg,
                    stages,
                    script_log,
                });
            }
            UnwantedExtAction::Off => {}
        }
    }

    // Step 5: Atomic / Cross-Volume Publish to Category Target Directory
    if cancel.load(Ordering::Relaxed) {
        let _ = std::fs::remove_dir_all(&publish_staging);
        return Err(NzbError::Cancelled);
    }
    if job.status != JobStatus::Moving {
        job.status = JobStatus::Moving;
        let _ = store.update_job(job);
    }
    let (target_base, omit_subdir) = resolve_job_target_dir(cfg, &job.category);
    assert_within_allowed_roots(&target_base, &cfg.effective_root_dirs())?;

    if faults.disk_full_complete.load(Ordering::SeqCst) {
        let _ = std::fs::remove_dir_all(&publish_staging);
        return Err(NzbError::DiskFull(
            "Injected fault: complete destination disk full".into(),
        ));
    }
    if faults.fail_at_publish_start.load(Ordering::SeqCst) {
        let _ = std::fs::remove_dir_all(&publish_staging);
        return Err(NzbError::Storage(
            "Injected fault: crash at publish start".into(),
        ));
    }

    std::fs::create_dir_all(&target_base)?;

    let force_cross = faults.force_cross_device_copy.load(Ordering::SeqCst);
    let fail_after_publish = faults
        .fail_after_publish_before_commit
        .load(Ordering::SeqCst);
    let has_script = {
        let s = job.script.trim();
        !s.is_empty() && !s.eq_ignore_ascii_case("none") && !s.eq_ignore_ascii_case("default")
    };
    let dest_for_publish = if omit_subdir {
        target_base.clone()
    } else {
        let desired = target_base.join(nzbrush_core::nzb::sanitize_dir_name(&job.name));
        unique_dir_path(&desired)
    };

    // Execute publish AND atomic `published = true` persistence synchronously inside the SAME
    // `spawn_blocking` closure so:
    //  1. A shutdown during a slow cross-device copy cancels within ~4 MiB, cleans up the
    //     staging temp dir, leaves `work_dir` intact, and exits well within the shutdown window.
    //  2. Once the atomic rename into `complete_dir` succeeds, there is ZERO `.await` point
    //     before `store.update_job` persists `published = true` and `final_dir`, so even an
    //     aborted outer future can never leave an uncommitted published directory that would
    //     duplicate into `<name>.1` on restart.
    let partial_reason: Option<String> = if partial_broken_reasons.is_empty() {
        None
    } else {
        Some(sanitize_error_paths_for_config(
            &format!(
                "Partial/broken output retained (keep_broken_archives): {}",
                partial_broken_reasons.join("; ")
            ),
            cfg,
        ))
    };

    let staging_c = publish_staging.clone();
    let dest_c = dest_for_publish.clone();
    let unpack_c = unpack_staging.clone();
    let work_dir_c = job.work_dir.clone();
    let cancel_pub = Arc::clone(&cancel);
    let store_pub = Arc::clone(store);
    let mut job_snap = job.clone();
    if let Some(ref reason) = partial_reason {
        job_snap.fail_message = reason.clone();
        job_snap.warnings.push(reason.clone());
    }
    let pre_publish_stages = std::mem::take(&mut stages);

    let publish_res = tokio::task::spawn_blocking(move || {
        let published_files_opt: Result<Option<Vec<PathBuf>>> = if omit_subdir {
            let r = move_dir_contents(
                &staging_c,
                &dest_c,
                &job_snap.nzo_id,
                force_cross,
                &cancel_pub,
            );
            if r.is_ok() {
                let _ = std::fs::remove_dir_all(&staging_c);
            }
            r.map(Some)
        } else {
            publish_directory(&staging_c, &dest_c, force_cross, &cancel_pub).map(|()| None)
        };

        let published_files_opt = match published_files_opt {
            Ok(v) => v,
            Err(err) => {
                if matches!(err, NzbError::Cancelled) {
                    let _ = std::fs::remove_dir_all(&staging_c);
                }
                return Err(err);
            }
        };

        if fail_after_publish {
            // Preserve fault-injection point between publish and DB commit.
            return Ok((dest_c, Vec::new(), job_snap, true));
        }

        let final_files = match published_files_opt {
            Some(files) => files,
            None => collect_files_recursive(&dest_c)?,
        };
        let mut all_stages = pre_publish_stages;
        all_stages.push(StageLogEntry {
            name: "Move".into(),
            actions: vec![format!(
                "Published {} file(s) to {}",
                final_files.len(),
                dest_c.display()
            )],
        });

        job_snap.final_dir = Some(dest_c.clone());
        job_snap.published = true;
        job_snap.stage_log.extend(all_stages);
        if has_script {
            job_snap.status = JobStatus::RunningScript;
        }
        store_pub.update_job(&job_snap)?;

        // Clean up temporary staging & work directory only AFTER `published = true` is durable.
        let _ = std::fs::remove_dir_all(&unpack_c);
        let _ = std::fs::remove_dir_all(&work_dir_c);

        Ok::<_, NzbError>((dest_c, final_files, job_snap, false))
    })
    .await
    .map_err(|je| NzbError::Storage(format!("Publish worker panicked: {je}")))??;

    let (final_dir, final_files, updated_job, injected_commit_fault) = publish_res;
    if injected_commit_fault {
        // Record final_dir on job so caller can test crash between publish and DB commit
        job.final_dir = Some(final_dir);
        job.published = true;
        return Err(NzbError::Storage(
            "Injected fault: crash after publish before DB commit".into(),
        ));
    }
    *job = updated_job;

    // Step 6: Post-Processing Script via `NZBRUSH_*` env vars
    let is_partial = partial_reason.is_some();
    let script_pp_status = if is_partial {
        partial_broken_pp_status.max(1)
    } else {
        0
    };
    let script_log = maybe_run_pp_script(
        cfg,
        job,
        &final_dir,
        script_pp_status,
        !is_partial,
        &final_files,
        primary_group,
        &script_ctx,
        faults,
    )
    .await;

    if let Some(ref sl) = script_log {
        stages.push(StageLogEntry {
            name: "Script".into(),
            actions: vec![format!(
                "Script '{}' exited with code {}",
                sl.script_name, sl.exit_code
            )],
        });
        if !is_partial && cfg.script_can_fail && sl.exit_code != 0 {
            return Ok(PostProcResult::Failed {
                reason: format!(
                    "Post-processing script '{}' failed with exit code {}",
                    sl.script_name, sl.exit_code
                ),
                stages,
                script_log,
            });
        }
    }

    if let Some(reason) = partial_reason {
        return Ok(PostProcResult::CompletedPartial {
            final_dir,
            final_files,
            par2_verify: par2_verify_reports,
            par2_repair: par2_repair_reports,
            used_direct_unpack,
            reason,
            stages,
            script_log,
        });
    }

    Ok(PostProcResult::Completed {
        final_dir,
        final_files,
        par2_verify: par2_verify_reports,
        par2_repair: par2_repair_reports,
        used_direct_unpack,
        stages,
        script_log,
    })
}

#[allow(clippy::too_many_arguments)]
async fn maybe_run_pp_script(
    cfg: &Config,
    job: &JobRecord,
    dir: &Path,
    pp_status: i32,
    job_ok: bool,
    final_files: &[PathBuf],
    primary_group: &str,
    ctx: &PostProcScriptContext,
    faults: &FaultInjector,
) -> Option<ScriptLogRecord> {
    let sname = job.script.trim();
    if sname.is_empty()
        || sname.eq_ignore_ascii_case("none")
        || sname.eq_ignore_ascii_case("default")
    {
        return None;
    }
    faults.script_invocations.fetch_add(1, Ordering::SeqCst);
    let mut secrets: Vec<&str> = vec![&cfg.api_key, &cfg.nzb_key];
    if let Some(ref pw) = job.password {
        secrets.push(pw.as_str());
    }
    if let Some(ref cpw) = ctx.correct_password {
        secrets.push(cpw.as_str());
    }
    match run_post_proc_script(
        cfg,
        sname,
        job,
        dir,
        pp_status,
        job_ok,
        final_files,
        primary_group,
        ctx,
        &secrets,
    )
    .await
    {
        Ok(res) => Some(res.log_record),
        Err(e) => Some(ScriptLogRecord {
            id: 0,
            nzo_id: job.nzo_id.clone(),
            script_name: sname.to_string(),
            stage: "postproc".into(),
            exit_code: -1,
            output: format!("Failed to run script: {e}"),
            started_at: jiff::Timestamp::now().as_second(),
            finished_at: jiff::Timestamp::now().as_second(),
        }),
    }
}
