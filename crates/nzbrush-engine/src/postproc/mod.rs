mod archive_ops;
mod completeness;
mod du_reuse;
mod fs_ops;
mod par2_helpers;
mod publish;
#[cfg(test)]
mod tests;
mod unpack;

#[cfg(test)]
pub(crate) use fs_ops::cleanup_target_fs_staging_dirs_for_job;
pub(crate) use fs_ops::{
    collect_intact_prefix_paths, collect_intact_prefix_paths_for_files,
    extract_braced_password_after_cat_prefix, is_par2_file_path, is_primary_par2_file_path,
    sanitize_error_paths_for_config, split_leading_category_prefix,
    sweep_orphaned_target_fs_staging_dirs,
};
pub(crate) use par2_helpers::par2_set_has_complete_index;
pub(crate) use unpack::{append_extra_nzb_meta_passwords, load_job_nzb_meta_passwords};

use archive_ops::{collect_rar_candidates, run_rar_recovery_in_dir};
#[cfg(test)]
use archive_ops::{find_archive_entrypoints_for_job, NestedPar2Mutations};
#[cfg(test)]
use completeness::{
    consume_matching_reconstructed_spec, file_has_incomplete_assembly,
    is_absent_multivolume_archive_dedup_sibling, is_content_verified_duplicate_of_base,
};
use completeness::run_completeness_gate;
#[cfg(test)]
use du_reuse::{
    apply_nested_par2_mutations, dir_is_case_insensitive, evaluate_direct_unpack_reuse,
    is_archive_or_volume_path, logical_path_eq, swap_first_ascii_case, DirectUnpackReuseDecision,
    WorkDirPathNormalizer,
};
use fs_ops::{
    collect_damaged_par2_paths, find_par2_files_with_intact, find_sfv_files,
    insert_normalized_path, list_non_meta_files, path_matches_path_set, verify_sfv_files,
};
#[cfg(test)]
use fs_ops::{paths_refer_to_same_file, publish_directory, PathMatchIndex};
use par2_helpers::{
    append_repair_stage_actions, collect_colliding_par2_targets, format_capped_list,
    load_discovered_par2_sets, log_par2_set_verification, log_quick_check_ext_ignore_not_applied,
    map_par2_index_files, maybe_disambiguate_par2_set, merge_single_par2_set_update,
    prune_stale_recovery_slices, record_claimed_protected_paths, record_par2_covered_paths,
    record_rar_repaired_paths, resolve_multi_set_owned_paths, should_skip_heuristic_set,
    snapshot_work_dir_file_sizes, sync_par2_renamed_job_files, LoadedPar2Sets,
    ObfuscatedPar2SetAllowance, Par2SourceFileInfo,
};
#[cfg(test)]
use publish::resolve_safe_publish_staging_dest;
use publish::{maybe_run_pp_script, stage_and_publish_output};
use unpack::{run_unpack_stage, UnpackStageOutcome, UnpackStageOutput};

use crate::fault::FaultInjector;
use crate::scripts::PostProcScriptContext;
#[cfg(test)]
use nzbrush_core::archive::ArchiveFormat;
use nzbrush_core::archive::ExtractReport;
use nzbrush_core::config::{Config, PostProcessLevel};
#[cfg(test)]
use nzbrush_core::config::{EncryptedArchivePolicy, UnwantedExtAction};
use nzbrush_core::error::{NzbError, Result};
use nzbrush_core::par2::{
    apply_quick_check_ext_ignore, is_quick_check_ignored_file, refresh_recovery_slices,
    repair_par2_set_cancellable, update_report_recovery_slices,
    verify_par2_set_phase1_with_threads_cancellable,
    verify_par2_set_phase2_with_streaming_cancellable,
    verify_par2_set_with_exclusions_and_threads_cancellable,
    verify_par2_set_with_threads_cancellable, Par2RepairReport, Par2Set, Par2VerifyReport,
    StreamingPar2Verifier,
};
use nzbrush_core::rar_recovery::is_rar_rev_file;
#[cfg(test)]
use nzbrush_core::state::strip_dedup_filename_suffix;
use nzbrush_core::state::{JobRecord, JobStatus, ScriptLogRecord, StageLogEntry, StateStore};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tracing::Instrument;

/// Millisecond and microsecond performance breakdown collected across post-processing stages.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PostProcPerfSnapshot {
    pub par2_verify_ms: u64,
    pub par2_reread_bytes: u64,
    pub par2_repair_ms: u64,
    pub unpack_ms: u64,
    pub publish_ms: u64,
    pub script_ms: u64,
    pub publish_method: Option<String>,
    pub db_commit_us: u64,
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
        perf: Box<PostProcPerfSnapshot>,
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
        perf: Box<PostProcPerfSnapshot>,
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

fn format_par2_bootstrap_action(report: &Par2RecoveryFetchReport) -> String {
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
    format!("PAR2 missing-index bootstrap: {}", parts.join(", "))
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

    /// Fetch the smallest undownloaded `.volNN+MM.par2` recovery volume for each PAR2 stem
    /// that has no already-discovered primary PAR2 set on disk (e.g. when the base `.par2`
    /// index file was missing/corrupted on the news server or absent from the NZB).
    fn fetch_missing_index_volumes(
        &self,
        _discovered_set_ids: &HashSet<[u8; 16]>,
    ) -> impl std::future::Future<Output = Result<Par2RecoveryFetchReport>> + Send {
        async { Ok(Par2RecoveryFetchReport::default()) }
    }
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
    let pp_span = tracing::error_span!("postproc", nzo_id = %job.nzo_id);
    run_post_processing_inner(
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
    )
    .instrument(pp_span)
    .await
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
) -> Result<PostProcResult> {
    let verifying_baseline = store
        .get_job(&job.nzo_id)
        .ok()
        .flatten()
        .filter(|b| b.status == JobStatus::Verifying);
    sync_live_user_edits_with_baseline(store, job, verifying_baseline.as_ref());

    let mut stages: Vec<StageLogEntry> = Vec::new();
    let mut par2_verify_reports = Vec::new();
    let mut par2_repair_reports = Vec::new();
    let mut verified_ok = false;
    let mut outer_rar_recovery_attempted = false;
    let mut had_rar_repair = false;
    let mut partial_broken_reasons: Vec<String> = Vec::new();
    let mut partial_broken_pp_status: i32 = 0;
    let mut broken_output_files: HashSet<PathBuf> = HashSet::new();
    let mut claimed_protected_paths: HashSet<PathBuf> = HashSet::new();
    let mut par2_covered_paths: HashSet<PathBuf> = HashSet::new();
    let mut par2_broken_covered_paths: HashSet<PathBuf> = HashSet::new();
    let mut par2_detected_paths: HashSet<PathBuf> = HashSet::new();
    let mut rar_repaired_paths: HashSet<PathBuf> = HashSet::new();
    let mut sfv_verified_siblings: HashMap<String, PathBuf> = HashMap::new();
    let mut par2_reconstructed_from_scratch_specs: Vec<(String, u64)> = Vec::new();
    let mut par2_ignored_missing_specs: Vec<(String, u64)> = Vec::new();
    let mut missing_obf_index_max_bytes: Vec<u64> = Vec::new();
    let mut obfuscated_par2_allowances: Vec<ObfuscatedPar2SetAllowance> = Vec::new();
    let mut any_par2_set_failed = false;
    let mut par2_verify_us: u64 = 0;
    let mut par2_repair_us: u64 = 0;
    let mut pp_db_commit_us: u64 = 0;
    let dur_us = |d: std::time::Duration| -> u64 {
        if d.is_zero() {
            0
        } else {
            u64::try_from(d.as_micros()).unwrap_or(u64::MAX).max(1)
        }
    };
    let mut script_ctx = PostProcScriptContext {
        download_time,
        download_duration_ms,
        bytes_tried,
        ..Default::default()
    };

    // Step 1: Verification & Repair (Level >= 1)
    if job.pp_level.as_i32() >= PostProcessLevel::Repair.as_i32() {
        let mut verify_actions = Vec::new();
        let mut intact_downloaded_paths =
            collect_intact_prefix_paths(store, &job.nzo_id, &job.work_dir, true);
        let mut par2_paths = find_par2_files_with_intact(&job.work_dir, &intact_downloaded_paths)?;

        let LoadedPar2Sets {
            mut sets,
            mut primary_set_ids,
            mut heuristic_sources_by_set,
            sources_by_set: mut par2_sources_by_set,
        } = if par2_paths.is_empty() {
            LoadedPar2Sets::default()
        } else {
            load_discovered_par2_sets(par2_paths.clone()).await?
        };

        if cancel.load(Ordering::Relaxed) {
            return Err(NzbError::Cancelled);
        }

        // Bootstrap the smallest deferred `.volNN+MM.par2` volume for any PAR2 stem that has
        // no complete primary PAR2 index on disk (e.g. when the base `.par2` index file was
        // missing/430 on the server or absent from the NZB).
        let initial_discovered_set_ids: HashSet<[u8; 16]> = sets
            .iter()
            .filter(|(sid, set)| primary_set_ids.contains(*sid) && par2_set_has_complete_index(set))
            .map(|(sid, _)| *sid)
            .collect();
        let bootstrap_report = fetcher
            .fetch_missing_index_volumes(&initial_discovered_set_ids)
            .await?;
        if bootstrap_report.bytes_downloaded > 0 {
            job.bytes_downloaded = job
                .bytes_downloaded
                .saturating_add(bootstrap_report.bytes_downloaded);
            script_ctx.bytes_tried = script_ctx
                .bytes_tried
                .saturating_add(bootstrap_report.bytes_downloaded);
        }
        if bootstrap_report.attempted_volumes() > 0 {
            verify_actions.push(format_par2_bootstrap_action(&bootstrap_report));
        }
        if bootstrap_report.has_disk_volumes() {
            intact_downloaded_paths =
                collect_intact_prefix_paths(store, &job.nzo_id, &job.work_dir, true);
            par2_paths = find_par2_files_with_intact(&job.work_dir, &intact_downloaded_paths)?;
            if !par2_paths.is_empty() {
                let reloaded = load_discovered_par2_sets(par2_paths.clone()).await?;
                sets = reloaded.sets;
                primary_set_ids = reloaded.primary_set_ids;
                heuristic_sources_by_set = reloaded.heuristic_sources_by_set;
                par2_sources_by_set = reloaded.sources_by_set;
            }
        }

        for p in &par2_paths {
            insert_normalized_path(&mut par2_detected_paths, p.clone());
        }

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
            let par2_verify_threads = cfg.par2_threads;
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
                            &claimed_protected_paths,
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
                        let cancel_v = Arc::clone(&cancel);
                        let should_prune =
                            has_heuristic_files || !claimed_protected_paths.is_empty();
                        let claimed_v = if should_prune {
                            claimed_protected_paths.clone()
                        } else {
                            HashSet::new()
                        };
                        let verify_start = Instant::now();
                        let span = tracing::Span::current();
                        let (set, vrep) = tokio::task::spawn_blocking(move || {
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
                        .map_err(|je| {
                            NzbError::Par2(format!("PAR2 verify worker panicked: {je}"))
                        })??;
                        let phase1_d = verify_start.elapsed();
                        par2_verify_us = par2_verify_us.saturating_add(dur_us(phase1_d));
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
                            par2_repair_reports.iter().any(|r: &Par2RepairReport| {
                                r.repaired_slices > 0 || !r.all_zero_copy_renames
                            });
                        let sv_v = if prior_byte_repair {
                            None
                        } else {
                            streaming_par2.clone()
                        };
                        let cancel_v = Arc::clone(&cancel);
                        let should_prune =
                            has_heuristic_files || !claimed_protected_paths.is_empty();
                        let exclude_v = claimed_protected_paths.clone();
                        let verify_start = Instant::now();
                        let span = tracing::Span::current();
                        let (set, vrep) = tokio::task::spawn_blocking(move || {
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
                        .map_err(|je| {
                            NzbError::Par2(format!("PAR2 verify worker panicked: {je}"))
                        })??;
                        let verify_d = verify_start.elapsed();
                        par2_verify_us = par2_verify_us.saturating_add(dur_us(verify_d));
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
                            &claimed_protected_paths,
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
                    if (has_heuristic_files || !claimed_protected_paths.is_empty())
                        && prune_stale_recovery_slices(&mut set, &claimed_protected_paths) > 0
                    {
                        update_report_recovery_slices(&set, &mut vrep);
                    }
                    let index_file = index_file_map
                        .get(&sid)
                        .cloned()
                        .unwrap_or_else(|| format!("{}.par2", &vrep.set_id[..8]));
                    if multi_set && vrep.needs_repair {
                        let mut exclude_extra = claimed_protected_paths.clone();
                        for (other_sid, paths) in &owned_by_set {
                            if *other_sid != sid {
                                exclude_extra.extend(paths.iter().cloned());
                            }
                        }
                        let work_dir_v = job.work_dir.clone();
                        let prior_byte_repair =
                            par2_repair_reports.iter().any(|r: &Par2RepairReport| {
                                r.repaired_slices > 0 || !r.all_zero_copy_renames
                            });
                        let sv_v = if prior_byte_repair {
                            None
                        } else {
                            streaming_par2.clone()
                        };
                        let cancel_v = Arc::clone(&cancel);
                        let phase2_start = Instant::now();
                        let span = tracing::Span::current();
                        let (s2, v2) = tokio::task::spawn_blocking(move || {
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
                        par2_verify_us = par2_verify_us.saturating_add(dur_us(phase2_d));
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
                        &claimed_protected_paths,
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
                            set_id = %&vrep.set_id[..8],
                            index_file = %index_file,
                            skipped_files = %format_capped_list(&ignored_res.skipped_files, 15),
                            decision,
                            "PAR2 quick_check_ext_ignore skipped missing/damaged ignored extensions because all non-ignored files are intact"
                        );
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
                    } else {
                        log_quick_check_ext_ignore_not_applied(
                            &job.nzo_id,
                            "outer",
                            &vrep,
                            &cfg.quick_check_ext_ignore,
                        );
                    }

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
                        let has_unsafe_entries = vrep.files.iter().any(|f| f.unsafe_path);
                        // If an earlier set in this multi-set job already fetched extra `.par2` volumes
                        // into `work_dir`, merge any recovery slices for `sid` on disk BEFORE fetching more.
                        if !vrep.repairable && !has_unsafe_entries && any_recovery_fetched {
                            let work_dir_r = job.work_dir.clone();
                            let span = tracing::Span::current();
                            let (refreshed_set, refreshed_vrep) =
                                tokio::task::spawn_blocking(move || {
                                    let _enter = span.enter();
                                    let _ =
                                        refresh_recovery_slices(&mut set, &mut vrep, &work_dir_r)?;
                                    Ok::<_, NzbError>((set, vrep))
                                })
                                .await
                                .map_err(|je| {
                                    NzbError::Par2(format!("PAR2 refresh worker panicked: {je}"))
                                })??;
                            set = refreshed_set;
                            vrep = refreshed_vrep;
                            if (has_heuristic_files || !claimed_protected_paths.is_empty())
                                && prune_stale_recovery_slices(&mut set, &claimed_protected_paths)
                                    > 0
                            {
                                update_report_recovery_slices(&set, &mut vrep);
                            }
                        }

                        // Bounded iterative on-demand recovery volume fetch (and missing-IFSC
                        // metadata reload) until repairable or no further progress is possible.
                        const MAX_PAR2_RECOVERY_FETCH_ROUNDS: usize = 32;
                        let mut fetch_rounds = 0usize;
                        while vrep.needs_repair
                            && !vrep.repairable
                            && !has_unsafe_entries
                            && fetch_rounds < MAX_PAR2_RECOVERY_FETCH_ROUNDS
                        {
                            if cancel.load(Ordering::Relaxed) {
                                return Err(NzbError::Cancelled);
                            }
                            fetch_rounds += 1;
                            let missing_ifsc_before = !par2_set_has_complete_index(&set);
                            let shortage = vrep
                                .missing_or_damaged_slices
                                .saturating_sub(vrep.available_recovery_slices)
                                .max(usize::from(missing_ifsc_before));
                            if shortage == 0 {
                                break;
                            }
                            let before_disk_par2 = snapshot_work_dir_file_sizes(&job.work_dir);
                            let fetch_report =
                                fetcher.fetch_recovery_volumes(sid, shortage).await?;
                            if fetch_report.attempted_volumes() == 0 {
                                break;
                            }
                            if fetch_report.bytes_downloaded > 0 {
                                job.bytes_downloaded = job
                                    .bytes_downloaded
                                    .saturating_add(fetch_report.bytes_downloaded);
                                script_ctx.bytes_tried = script_ctx
                                    .bytes_tried
                                    .saturating_add(fetch_report.bytes_downloaded);
                            }
                            let after_disk_par2 = snapshot_work_dir_file_sizes(&job.work_dir);
                            let disk_par2_changed = after_disk_par2 != before_disk_par2;
                            let mut added_recovery_blocks = 0usize;
                            let mut gained_ifsc = false;
                            if fetch_report.has_disk_volumes() || disk_par2_changed {
                                any_recovery_fetched = true;
                                let intact_dl = collect_intact_prefix_paths(
                                    store,
                                    &job.nzo_id,
                                    &job.work_dir,
                                    true,
                                );
                                let disk_par2_paths =
                                    find_par2_files_with_intact(&job.work_dir, &intact_dl)?;
                                for p in &disk_par2_paths {
                                    insert_normalized_path(&mut par2_detected_paths, p.clone());
                                }
                                let has_non_ext_par2 = disk_par2_paths.iter().any(|p| {
                                    !p.extension()
                                        .and_then(|e| e.to_str())
                                        .is_some_and(|e| e.eq_ignore_ascii_case("par2"))
                                });
                                if missing_ifsc_before || has_non_ext_par2 {
                                    let reloaded =
                                        load_discovered_par2_sets(disk_par2_paths).await?;
                                    if let Some(fresh_set) = reloaded.sets.get(&sid).cloned() {
                                        let (added_m, gained_m) =
                                            merge_single_par2_set_update(&mut set, fresh_set);
                                        added_recovery_blocks =
                                            added_recovery_blocks.saturating_add(added_m);
                                        gained_ifsc = gained_m;
                                    }
                                    if let Some(srcs) = reloaded.sources_by_set.get(&sid) {
                                        par2_sources_by_set.insert(sid, srcs.clone());
                                    }
                                    update_report_recovery_slices(&set, &mut vrep);
                                } else {
                                    let work_dir_r = job.work_dir.clone();
                                    let span = tracing::Span::current();
                                    let (refreshed_set, refreshed_vrep, added) =
                                        tokio::task::spawn_blocking(move || {
                                            let _enter = span.enter();
                                            let added = refresh_recovery_slices(
                                                &mut set,
                                                &mut vrep,
                                                &work_dir_r,
                                            )?;
                                            Ok::<_, NzbError>((set, vrep, added))
                                        })
                                        .await
                                        .map_err(
                                            |je| {
                                                NzbError::Par2(format!(
                                                    "PAR2 refresh worker panicked: {je}"
                                                ))
                                            },
                                        )??;
                                    set = refreshed_set;
                                    vrep = refreshed_vrep;
                                    added_recovery_blocks = added;
                                }
                                if (has_heuristic_files || !claimed_protected_paths.is_empty())
                                    && prune_stale_recovery_slices(
                                        &mut set,
                                        &claimed_protected_paths,
                                    ) > 0
                                {
                                    update_report_recovery_slices(&set, &mut vrep);
                                }
                                if gained_ifsc {
                                    let mut exclude_extra = claimed_protected_paths.clone();
                                    for (other_sid, paths) in &owned_by_set {
                                        if *other_sid != sid {
                                            exclude_extra.extend(paths.iter().cloned());
                                        }
                                    }
                                    let work_dir_iv = job.work_dir.clone();
                                    let cancel_iv = Arc::clone(&cancel);
                                    let ifsc_verify_start = Instant::now();
                                    let span = tracing::Span::current();
                                    let (re_set, re_vrep) =
                                        tokio::task::spawn_blocking(move || {
                                            let _enter = span.enter();
                                            let rv =
                                            verify_par2_set_with_exclusions_and_threads_cancellable(
                                                &set,
                                                &work_dir_iv,
                                                None,
                                                full_md5,
                                                &exclude_extra,
                                                par2_verify_threads,
                                                Some(&cancel_iv),
                                            )?;
                                            Ok::<_, NzbError>((set, rv))
                                        })
                                        .await
                                        .map_err(
                                            |je| {
                                                NzbError::Par2(format!(
                                                    "PAR2 IFSC re-verify worker panicked: {je}"
                                                ))
                                            },
                                        )??;
                                    par2_verify_us = par2_verify_us
                                        .saturating_add(dur_us(ifsc_verify_start.elapsed()));
                                    set = re_set;
                                    vrep = re_vrep;
                                    if (has_heuristic_files || !claimed_protected_paths.is_empty())
                                        && prune_stale_recovery_slices(
                                            &mut set,
                                            &claimed_protected_paths,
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
                                        &claimed_protected_paths,
                                        &owned_by_set,
                                        &mut verify_actions,
                                    );
                                    let _ = apply_quick_check_ext_ignore(
                                        &mut vrep,
                                        &cfg.quick_check_ext_ignore,
                                    );
                                }
                                tracing::info!(
                                    component = "par2",
                                    nzo_id = %job.nzo_id,
                                    set_id = %&vrep.set_id[..8],
                                    added_recovery_slices = added_recovery_blocks,
                                    gained_ifsc,
                                    needed_slices = vrep.missing_or_damaged_slices,
                                    available_slices = vrep.available_recovery_slices,
                                    repairable = vrep.repairable,
                                    "Merged fetched PAR2 recovery slices"
                                );
                            }
                            verify_actions.push(format_par2_recovery_fetch_action(
                                &fetch_report,
                                added_recovery_blocks,
                            ));
                            if added_recovery_blocks == 0
                                && !gained_ifsc
                                && (fetch_report.bytes_downloaded == 0 || !disk_par2_changed)
                            {
                                break;
                            }
                        }

                        if cancel.load(Ordering::Relaxed) {
                            return Err(NzbError::Cancelled);
                        }

                        // If PAR2 alone does not have enough recovery blocks, try RAR Recovery Record / `.rev`
                        // volumes when RAR candidates or `.rev` files are present, then re-verify PAR2.
                        if vrep.needs_repair && !vrep.repairable && !outer_rar_recovery_attempted {
                            let work_files_rr = list_non_meta_files(&job.work_dir)?;
                            let rar_cands = collect_rar_candidates(&work_files_rr);
                            let has_rev = work_files_rr.iter().any(|p| is_rar_rev_file(p));
                            if has_rev || !rar_cands.is_empty() {
                                outer_rar_recovery_attempted = true;
                                tracing::info!(
                                    component = "unpack",
                                    nzo_id = %job.nzo_id,
                                    trigger = "par2_shortfall",
                                    set_id = %&vrep.set_id[..8],
                                    has_rev,
                                    rar_candidates = rar_cands.len(),
                                    "Attempting RAR .rev/RR recovery before declaring PAR2 unrepairable"
                                );
                                if job.status != JobStatus::Repairing {
                                    job.status = JobStatus::Repairing;
                                    let t_db = Instant::now();
                                    let _ = store.update_job_progress(job);
                                    pp_db_commit_us =
                                        pp_db_commit_us.saturating_add(dur_us(t_db.elapsed()));
                                }
                                let rar_rec_start = Instant::now();
                                let rrep =
                                    run_rar_recovery_in_dir(&job.work_dir, rar_cands, &cancel)
                                        .await?;
                                par2_repair_us =
                                    par2_repair_us.saturating_add(dur_us(rar_rec_start.elapsed()));
                                if rrep.did_repair() {
                                    had_rar_repair = true;
                                    record_rar_repaired_paths(
                                        &job.work_dir,
                                        &rrep,
                                        &mut rar_repaired_paths,
                                    );
                                    for act in &rrep.actions {
                                        verify_actions
                                            .push(sanitize_error_paths_for_config(act, cfg));
                                    }
                                    let mut exclude_extra = claimed_protected_paths.clone();
                                    for (other_sid, paths) in &owned_by_set {
                                        if *other_sid != sid {
                                            exclude_extra.extend(paths.iter().cloned());
                                        }
                                    }
                                    let work_dir_v2 = job.work_dir.clone();
                                    let cancel_v2 = Arc::clone(&cancel);
                                    let reverify_start = Instant::now();
                                    let span = tracing::Span::current();
                                    let (re_set, re_vrep) =
                                        tokio::task::spawn_blocking(move || {
                                            let _enter = span.enter();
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
                                        .map_err(
                                            |je| {
                                                NzbError::Par2(format!(
                                                    "PAR2 verify worker panicked: {je}"
                                                ))
                                            },
                                        )??;
                                    set = re_set;
                                    vrep = re_vrep;
                                    if (has_heuristic_files || !claimed_protected_paths.is_empty())
                                        && prune_stale_recovery_slices(
                                            &mut set,
                                            &claimed_protected_paths,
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
                                        &claimed_protected_paths,
                                        &owned_by_set,
                                        &mut verify_actions,
                                    );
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
                                        let decision =
                                            if ignored_res.non_ignored_needs_reconstruction {
                                                "realign_only"
                                            } else {
                                                "skip_repair"
                                            };
                                        tracing::info!(
                                            component = "par2",
                                            nzo_id = %job.nzo_id,
                                            set_id = %&vrep.set_id[..8],
                                            index_file = %index_file,
                                            skipped_files = %format_capped_list(&ignored_res.skipped_files, 15),
                                            decision,
                                            "PAR2 quick_check_ext_ignore applied after RAR recovery"
                                        );
                                        let suffix = if ignored_res.non_ignored_needs_reconstruction
                                        {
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
                                    let reverify_d = reverify_start.elapsed();
                                    par2_verify_us =
                                        par2_verify_us.saturating_add(dur_us(reverify_d));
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
                        }

                        if !vrep.needs_repair {
                            record_claimed_protected_paths(
                                &job.work_dir,
                                &vrep,
                                None,
                                &mut claimed_protected_paths,
                            );
                            record_par2_covered_paths(
                                &job.work_dir,
                                &set,
                                &vrep,
                                None,
                                &mut par2_covered_paths,
                                &mut par2_reconstructed_from_scratch_specs,
                                &mut par2_ignored_missing_specs,
                            );
                            processed_par2_set_stats.push((
                                sid,
                                set.files.len(),
                                vrep.total_slices.max(set.total_input_slices()),
                                set.slice_size,
                            ));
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
                            let shortfall_slices = vrep
                                .missing_or_damaged_slices
                                .saturating_sub(vrep.available_recovery_slices);
                            if cfg.keep_broken_archives {
                                tracing::warn!(
                                    component = "par2",
                                    nzo_id = %job.nzo_id,
                                    set_id = %&vrep.set_id[..8],
                                    index_file = %index_file,
                                    needed_slices = vrep.missing_or_damaged_slices,
                                    available_slices = vrep.available_recovery_slices,
                                    shortfall_slices,
                                    unsafe_paths = !unsafe_names.is_empty(),
                                    keep_broken_archives = cfg.keep_broken_archives,
                                    "PAR2 set unrepairable; continuing due to keep_broken_archives"
                                );
                            } else {
                                tracing::error!(
                                    component = "par2",
                                    nzo_id = %job.nzo_id,
                                    set_id = %&vrep.set_id[..8],
                                    index_file = %index_file,
                                    needed_slices = vrep.missing_or_damaged_slices,
                                    available_slices = vrep.available_recovery_slices,
                                    shortfall_slices,
                                    unsafe_paths = !unsafe_names.is_empty(),
                                    keep_broken_archives = cfg.keep_broken_archives,
                                    "PAR2 set unrepairable"
                                );
                            }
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
                                let warn_msg =
                                    format!("{msg}; continuing due to keep_broken_archives");
                                verify_actions.push(warn_msg.clone());
                                let _ = store.record_warning("WARNING", &warn_msg);
                                partial_broken_reasons.push(msg);
                                partial_broken_pp_status |= 1;
                                collect_damaged_par2_paths(
                                    &job.work_dir,
                                    &vrep,
                                    &mut broken_output_files,
                                );
                                record_claimed_protected_paths(
                                    &job.work_dir,
                                    &vrep,
                                    None,
                                    &mut claimed_protected_paths,
                                );
                                let mut ignored_scratch = Vec::new();
                                let mut ignored_missing_scratch = Vec::new();
                                record_par2_covered_paths(
                                    &job.work_dir,
                                    &set,
                                    &vrep,
                                    None,
                                    &mut par2_broken_covered_paths,
                                    &mut ignored_scratch,
                                    &mut ignored_missing_scratch,
                                );
                                par2_verify_reports.push(vrep);
                                all_sets_ok = false;
                                any_par2_set_failed = true;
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
                            let t_db = Instant::now();
                            let _ = store.update_job_progress(job);
                            pp_db_commit_us =
                                pp_db_commit_us.saturating_add(dur_us(t_db.elapsed()));
                        }
                        let work_dir_rep = job.work_dir.clone();
                        let par2_inplace = cfg.par2_inplace;
                        let par2_threads = cfg.par2_threads;
                        let par2_memory_mb = cfg.par2_memory_mb;
                        let cancel_rep = Arc::clone(&cancel);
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
                            tokio::task::spawn_blocking(move || {
                                let _enter = span.enter();
                                let rrep = repair_par2_set_cancellable(
                                    &set,
                                    &work_dir_rep,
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
                                NzbError::Par2(format!("PAR2 repair worker panicked: {je}"))
                            })??;
                        let repair_d = repair_start.elapsed();
                        par2_repair_us = par2_repair_us.saturating_add(dur_us(repair_d));
                        let repair_elapsed_ms = repair_d.as_millis() as u64;
                        set = repaired_set;
                        vrep = repaired_vrep;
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
                            pp_db_commit_us =
                                pp_db_commit_us.saturating_add(dur_us(t_db.elapsed()));
                            record_par2_covered_paths(
                                &job.work_dir,
                                &set,
                                &vrep,
                                Some(&rrep),
                                &mut par2_covered_paths,
                                &mut par2_reconstructed_from_scratch_specs,
                                &mut par2_ignored_missing_specs,
                            );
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
                        record_claimed_protected_paths(
                            &job.work_dir,
                            &vrep,
                            Some(&rrep),
                            &mut claimed_protected_paths,
                        );
                        par2_repair_reports.push(rrep);
                    } else {
                        record_claimed_protected_paths(
                            &job.work_dir,
                            &vrep,
                            None,
                            &mut claimed_protected_paths,
                        );
                        record_par2_covered_paths(
                            &job.work_dir,
                            &set,
                            &vrep,
                            None,
                            &mut par2_covered_paths,
                            &mut par2_reconstructed_from_scratch_specs,
                            &mut par2_ignored_missing_specs,
                        );
                    }

                    processed_par2_set_stats.push((
                        sid,
                        set.files.len(),
                        vrep.total_slices.max(set.total_input_slices()),
                        set.slice_size,
                    ));
                    par2_verify_reports.push(vrep);
                    all_sets_ok &= true;
                }
            }
            for (sid, file_count, total_slices, slice_size) in processed_par2_set_stats {
                let Some(sources) = par2_sources_by_set.get(&sid) else {
                    continue;
                };
                let active_sources: Vec<&Par2SourceFileInfo> = sources
                    .iter()
                    .filter(|src| !path_matches_path_set(&claimed_protected_paths, &src.path))
                    .collect();
                let obf_sources: Vec<&&Par2SourceFileInfo> = active_sources
                    .iter()
                    .filter(|src| {
                        !src.path
                            .extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|e| e.eq_ignore_ascii_case("par2"))
                    })
                    .collect();
                if obf_sources.is_empty() {
                    continue;
                }
                let protected_bytes = (total_slices as u64).saturating_mul(slice_size);
                let max_recovery_vol_bytes = protected_bytes
                    .saturating_mul(2)
                    .saturating_add(1024 * 1024)
                    .max(2 * 1024 * 1024);
                let source_stems_lower: HashSet<String> = obf_sources
                    .iter()
                    .filter_map(|src| {
                        src.path
                            .file_stem()
                            .map(|s| s.to_string_lossy().to_ascii_lowercase())
                    })
                    .filter(|s| !s.is_empty())
                    .collect();
                obfuscated_par2_allowances.push(ObfuscatedPar2SetAllowance {
                    max_recovery_vol_bytes,
                    source_stems_lower,
                });
                let has_index_only_source = active_sources
                    .iter()
                    .any(|src| src.has_metadata && !src.has_recovery_slices);
                if !has_index_only_source {
                    let est_index = 4096u64
                        .saturating_add((file_count as u64).saturating_mul(256))
                        .saturating_add((total_slices as u64).saturating_mul(24));
                    let max_allowed_bytes = est_index.saturating_mul(4).max(262_144);
                    missing_obf_index_max_bytes.push(max_allowed_bytes);
                }
            }
            verified_ok = all_sets_ok;
            stages.push(StageLogEntry {
                name: "Repair".into(),
                actions: verify_actions,
            });
        } else if !verify_actions.is_empty() {
            append_repair_stage_actions(&mut stages, verify_actions);
        }

        // Step 1b: Attempt RAR Recovery Record / `.rev` repair when incomplete non-PAR2 file(s)
        // remain uncovered after PAR2 (e.g. `pp=Repair` with RAR5 `-rr` / `.rev` and no PAR2),
        // before running the SFV fallback so repaired RAR volumes pass SFV verification.
        if !outer_rar_recovery_attempted {
            let job_files_rr = store.get_job_files(&job.nzo_id)?;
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
            let seg_summaries_rr = store.get_job_file_segment_summaries(&job.nzo_id)?;
            let mut has_uncovered_incomplete = false;
            for f in &job_files_rr {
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
                if sum.incomplete_segment_count() == 0 && !sum.has_incomplete_assembly(f.completed)
                {
                    continue;
                }
                let fpath = job.work_dir.join(&f.filename);
                if path_matches_path_set(&par2_covered_paths, &fpath)
                    || path_matches_path_set(&par2_broken_covered_paths, &fpath)
                    || path_matches_path_set(&broken_output_files, &fpath)
                    || path_matches_path_set(&rar_repaired_paths, &fpath)
                {
                    continue;
                }
                if is_quick_check_ignored_file(&f.filename, &cfg.quick_check_ext_ignore)
                    && non_par2_data_count_rr > 0
                {
                    continue;
                }
                if fpath.is_file()
                    && path_matches_path_set(&par2_detected_paths, &fpath)
                    && !path_matches_path_set(&claimed_protected_paths, &fpath)
                {
                    continue;
                }
                has_uncovered_incomplete = true;
                break;
            }

            if has_uncovered_incomplete {
                let work_files_rr = list_non_meta_files(&job.work_dir)?;
                let rar_cands = collect_rar_candidates(&work_files_rr);
                let has_rev = work_files_rr.iter().any(|p| is_rar_rev_file(p));
                if has_rev || !rar_cands.is_empty() {
                    outer_rar_recovery_attempted = true;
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
                        pp_db_commit_us = pp_db_commit_us.saturating_add(dur_us(t_db.elapsed()));
                    }
                    let rar_rec_start = Instant::now();
                    let rrep = run_rar_recovery_in_dir(&job.work_dir, rar_cands, &cancel).await?;
                    par2_repair_us = par2_repair_us.saturating_add(dur_us(rar_rec_start.elapsed()));
                    if rrep.did_repair() {
                        had_rar_repair = true;
                        if !any_par2_set_failed {
                            verified_ok = true;
                        }
                        record_rar_repaired_paths(&job.work_dir, &rrep, &mut rar_repaired_paths);
                        let sanitized: Vec<String> = rrep
                            .actions
                            .iter()
                            .map(|a| sanitize_error_paths_for_config(a, cfg))
                            .collect();
                        append_repair_stage_actions(&mut stages, sanitized);
                    }
                }
            }
        }

        // Step 1c: SFV fallback when no PAR2 files are present (runs after Step 1b RAR `.rev`/RR
        // repair so repaired RAR volumes pass SFV verification).
        if par2_paths.is_empty() && cfg.sfv_check {
            let sfv_files = find_sfv_files(&job.work_dir)?;
            if !sfv_files.is_empty() {
                let sfv_job_files = store.get_job_files(&job.nzo_id)?;
                let sfv_seg_summaries = store.get_job_file_segment_summaries(&job.nzo_id)?;
                let mut incomplete_job_paths: HashSet<PathBuf> = HashSet::new();
                for f in &sfv_job_files {
                    if f.deleted {
                        continue;
                    }
                    let fpath = job.work_dir.join(&f.filename);
                    if path_matches_path_set(&rar_repaired_paths, &fpath) {
                        continue;
                    }
                    let sum = sfv_seg_summaries
                        .get(&f.file_index)
                        .copied()
                        .unwrap_or_default();
                    if sum.incomplete_segment_count() > 0
                        || sum.has_incomplete_assembly(f.completed)
                    {
                        insert_normalized_path(&mut incomplete_job_paths, fpath);
                    }
                }
                let (skipped_incomplete_sfv_files, complete_sfv_files): (
                    Vec<PathBuf>,
                    Vec<PathBuf>,
                ) = sfv_files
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
                            && !is_quick_check_ignored_file(
                                &f.filename,
                                &cfg.quick_check_ext_ignore,
                            )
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
                            sfv_verified_siblings = report.verified_sibling_matches;
                            if count > 0 {
                                verified_ok = true;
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
                            let reason = sanitize_error_paths_for_config(
                                &format!("SFV verification failed: {e}"),
                                cfg,
                            );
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
                } else if !sfv_actions.is_empty() {
                    stages.push(StageLogEntry {
                        name: "Verify".into(),
                        actions: sfv_actions,
                    });
                }
            }
        }
    }

    // Step 2: Unpack (Level >= 2)
    let unpack_stage_start = Instant::now();
    let UnpackStageOutput {
        unpack_staging,
        unpack_on_target_fs,
        remote_staging_guard,
        used_direct_unpack,
        mut archive_source_files,
        expected_extracted_files,
        extracted_any,
    } = match run_unpack_stage(
        cfg,
        store,
        job,
        verifying_baseline.as_ref(),
        primary_group,
        direct_unpack_report,
        indexer_header_pw,
        faults,
        &cancel,
        verified_ok,
        had_rar_repair,
        &mut outer_rar_recovery_attempted,
        &mut par2_verify_reports,
        &mut par2_repair_reports,
        &mut stages,
        &mut partial_broken_reasons,
        &mut partial_broken_pp_status,
        &mut broken_output_files,
        &mut rar_repaired_paths,
        &mut script_ctx,
    )
    .await?
    {
        UnpackStageOutcome::Continue(output) => output,
        UnpackStageOutcome::Finish(result) => return Ok(result),
    };
    let unpack_stage_d = unpack_stage_start.elapsed();
    let unpack_ms = if job.pp_level.as_i32() < PostProcessLevel::Unpack.as_i32() {
        0
    } else if !used_direct_unpack && extracted_any {
        (dur_us(unpack_stage_d) / 1000).max(1)
    } else {
        unpack_stage_d.as_millis() as u64
    };

    // Completeness Gate (runs at ALL `pp_level`s, including `PostProcessLevel::Download`)
    sync_live_user_edits_with_baseline(store, job, verifying_baseline.as_ref());
    if let Some(reason) = run_completeness_gate(
        cfg,
        store,
        job,
        &unpack_staging,
        extracted_any,
        verified_ok,
        &par2_verify_reports,
        &par2_repair_reports,
        &par2_reconstructed_from_scratch_specs,
        &par2_ignored_missing_specs,
        &missing_obf_index_max_bytes,
        &obfuscated_par2_allowances,
        &sfv_verified_siblings,
        &rar_repaired_paths,
        &broken_output_files,
        &par2_broken_covered_paths,
        &mut archive_source_files,
        &mut claimed_protected_paths,
        &mut par2_covered_paths,
        &mut par2_detected_paths,
        &mut stages,
    )
    .await?
    {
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

    let par2_reread_bytes = par2_verify_reports
        .iter()
        .map(|r| r.disk_reread_bytes)
        .fold(0u64, u64::saturating_add);
    let pp_perf = PostProcPerfSnapshot {
        par2_verify_ms: if par2_verify_us == 0 {
            0
        } else {
            (par2_verify_us / 1000).max(1)
        },
        par2_reread_bytes,
        par2_repair_ms: if par2_repair_us == 0 {
            0
        } else {
            (par2_repair_us / 1000).max(1)
        },
        unpack_ms,
        publish_ms: 0,
        script_ms: 0,
        publish_method: None,
        db_commit_us: pp_db_commit_us,
    };

    // Steps 3-6: Stage, cleanup, atomic/cross-FS publish, and post-processing script
    stage_and_publish_output(
        cfg,
        store,
        job,
        verifying_baseline.as_ref(),
        primary_group,
        faults,
        cancel,
        unpack_staging,
        unpack_on_target_fs,
        remote_staging_guard,
        used_direct_unpack,
        extracted_any,
        expected_extracted_files,
        archive_source_files,
        claimed_protected_paths,
        broken_output_files,
        verified_ok,
        partial_broken_reasons,
        partial_broken_pp_status,
        par2_verify_reports,
        par2_repair_reports,
        stages,
        script_ctx,
        pp_perf,
    )
    .await
}
