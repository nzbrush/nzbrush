use crate::fault::FaultInjector;
use crate::scripts::{run_post_proc_script, PostProcScriptContext};
use nzbrush_core::archive::{
    detect_archive_format, extract_archive_set_with_options, is_first_rar_volume,
    resolve_password_candidates, ArchiveFormat, ExtractOptions, ExtractOutcome, ExtractReport,
    PasswordCandidate,
};
use nzbrush_core::category::{resolve_category_dir};
use nzbrush_core::config::{
    Config, EncryptedArchivePolicy, PostProcessLevel, UnwantedExtAction,
};
use nzbrush_core::error::{NzbError, Result};
use nzbrush_core::nzb::extract_braced_password;
use nzbrush_core::par2::{
    load_par2_files, par2_report_owned_paths, refresh_recovery_slices, repair_par2_set_cancellable,
    verify_par2_set_cancellable, verify_par2_set_phase1_cancellable,
    verify_par2_set_phase2_cancellable, verify_par2_set_with_exclusions_cancellable,
    Par2RepairReport, Par2Set, Par2VerifyReport, StreamingPar2Verifier,
};
use nzbrush_core::rar_recovery::{attempt_rar_recovery, is_rar_rev_file, RarRecoveryReport};
use nzbrush_core::sorting::{
    assert_within_allowed_roots, collect_files_recursive, contains_disc_structure,
    plan_file_sort_in_root, run_cleanup_and_checks, select_deobfuscation_target,
    unwrap_single_wrapper_dir,
};
use nzbrush_core::state::{JobRecord, JobStatus, ScriptLogRecord, StageLogEntry, StateStore};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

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

/// Callback interface allowing post-processing to request extra PAR2 recovery volumes on demand.
#[allow(async_fn_in_trait)]
pub trait Par2VolumeFetcher {
    /// Fetch up to `needed_slices` worth of undownloaded PAR2 recovery volumes belonging to `target_set_id`.
    /// Returns `(files_downloaded, bytes_downloaded)`.
    async fn fetch_recovery_volumes(
        &self,
        target_set_id: [u8; 16],
        needed_slices: usize,
    ) -> Result<(usize, u64)>;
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
                        let vrep = verify_par2_set_phase1_cancellable(
                            &set,
                            &work_dir_v,
                            sv_v.as_deref(),
                            full_md5,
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
                        let vrep = verify_par2_set_cancellable(
                            &set,
                            &work_dir_v,
                            sv_v.as_deref(),
                            full_md5,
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
                    .map_err(|je| NzbError::Par2(format!("PAR2 Phase 2 worker panicked: {je}")))??;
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
                        let (fetched, fetched_bytes) =
                            fetcher.fetch_recovery_volumes(sid, shortage).await?;
                        if fetched_bytes > 0 {
                            job.bytes_downloaded =
                                job.bytes_downloaded.saturating_add(fetched_bytes);
                            script_ctx.bytes_tried =
                                script_ctx.bytes_tried.saturating_add(fetched_bytes);
                        }
                        if fetched > 0 {
                            any_recovery_fetched = true;
                            verify_actions.push(format!(
                                "Fetched {fetched} additional PAR2 recovery volume(s) on demand"
                            ));
                            // Merge newly fetched recovery slices directly into `set` & `vrep`
                            // without re-reading any data files from disk!
                            let work_dir_r = job.work_dir.clone();
                            let (refreshed_set, refreshed_vrep) =
                                tokio::task::spawn_blocking(move || {
                                    let _ = refresh_recovery_slices(
                                        &mut set,
                                        &mut vrep,
                                        &work_dir_r,
                                    )?;
                                    Ok::<_, NzbError>((set, vrep))
                                })
                                .await
                                .map_err(|je| {
                                    NzbError::Par2(format!("PAR2 refresh worker panicked: {je}"))
                                })??;
                            set = refreshed_set;
                            vrep = refreshed_vrep;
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
                                    verify_actions
                                        .push(sanitize_error_paths_for_config(act, cfg));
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
                                    let rv = verify_par2_set_with_exclusions_cancellable(
                                        &set,
                                        &work_dir_v2,
                                        None,
                                        full_md5,
                                        &exclude_extra,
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
                            collect_damaged_par2_paths(&job.work_dir, &vrep, &mut broken_output_files);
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
                        let reason =
                            sanitize_error_paths_for_config(&format!("SFV verification failed: {e}"), cfg);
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
        let name_pw = extract_braced_password(&job.name)
            .or_else(|| job.source.original_filename.as_deref().and_then(extract_braced_password));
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
                record_extract_password_meta(&du_rep, &passwords, job.password.as_deref(), &mut script_ctx);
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
                        let rrep =
                            match run_rar_recovery_in_dir(&job.work_dir, rar_cands, &cancel).await {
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
                            let msg = "Unpacking failed, archive requires a password".to_string();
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
                        let rrep =
                            match run_rar_recovery_in_dir(&parent, rar_cands, &cancel).await {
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
                        ExtractOutcome::Corrupt(_) | ExtractOutcome::WrongPassword { .. } => {}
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
        let fname = f
            .file_name()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        let is_par2 = fname.ends_with(".par2");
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
    let skip_deobfuscate = (extracted_any
        && unpack_staging.exists()
        && contains_disc_structure(&unpack_staging))
        || contains_disc_structure(&job.work_dir);
    let deobf_target = select_deobfuscation_target(&job.name, &candidate_files, skip_deobfuscate, cfg);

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
        let msg = format!("Unwanted extension detected in final files: {}", names.join(", "));
        match cfg.unwanted_extensions_mode {
            UnwantedExtAction::Pause => {
                let _ = std::fs::remove_dir_all(&publish_staging);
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
    let fail_after_publish = faults.fail_after_publish_before_commit.load(Ordering::SeqCst);
    let has_script = {
        let s = job.script.trim();
        !s.is_empty() && !s.eq_ignore_ascii_case("none") && !s.eq_ignore_ascii_case("default")
    };
    let dest_for_publish = if omit_subdir {
        target_base.clone()
    } else {
        let desired = target_base.join(nzbrush_core::nzb::sanitize_filename(&job.name));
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
    if sname.is_empty() || sname.eq_ignore_ascii_case("none") || sname.eq_ignore_ascii_case("default") {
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

fn record_extract_password_meta(
    rep: &ExtractReport,
    passwords: &[PasswordCandidate],
    job_pw: Option<&str>,
    ctx: &mut PostProcScriptContext,
) {
    if rep.encrypted {
        ctx.encrypted = true;
        if ctx.correct_password.is_none() {
            if let Some(ref src) = rep.used_password_source {
                if let Some(cand) = passwords.iter().find(|p| p.source == *src) {
                    ctx.correct_password = Some(cand.value.clone());
                }
            }
        }
        if ctx.correct_password.is_none() {
            ctx.correct_password = job_pw.map(String::from);
        }
    }
}

/// Replace any local absolute paths embedded in an error string with their basename
/// so user-facing `fail_message` fields never leak server filesystem paths (including paths with spaces).
#[allow(dead_code)]
pub(crate) fn sanitize_error_paths(msg: &str) -> String {
    sanitize_error_paths_with_roots(msg, &[])
}

/// Sanitize local paths using configured NZBrush root directories plus system temp/home roots.
pub(crate) fn sanitize_error_paths_for_config(msg: &str, cfg: &Config) -> String {
    let mut roots: Vec<PathBuf> = vec![
        cfg.download_dir.clone(),
        cfg.complete_dir.clone(),
        cfg.admin_dir.clone(),
    ];
    roots.extend(cfg.effective_root_dirs());
    let refs: Vec<&Path> = roots.iter().map(PathBuf::as_path).collect();
    sanitize_error_paths_with_roots(msg, &refs)
}

/// Sanitize local paths by first stripping any paths rooted under `extra_roots`, system `temp_dir`,
/// or `HOME` (plus canonicalized variants, sorted longest-first), then applying a space-safe heuristic.
pub(crate) fn sanitize_error_paths_with_roots(msg: &str, extra_roots: &[&Path]) -> String {
    let roots = collect_known_roots(extra_roots);
    let after_roots = strip_known_root_paths(msg, &roots);
    strip_heuristic_paths(&after_roots)
}

fn collect_known_roots(extra_roots: &[&Path]) -> Vec<String> {
    let mut candidates: Vec<PathBuf> = extra_roots.iter().map(|p| p.to_path_buf()).collect();
    candidates.push(std::env::temp_dir());
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        if !home.is_empty() {
            candidates.push(PathBuf::from(home));
        }
    }

    let mut set: HashSet<String> = HashSet::new();
    for path in candidates {
        for variant in [Some(path.clone()), std::fs::canonicalize(&path).ok()]
            .into_iter()
            .flatten()
        {
            let s = variant.to_string_lossy();
            let norm = s.trim_end_matches(['/', '\\']);
            if norm.len() >= 2 && norm.starts_with('/') {
                set.insert(norm.to_string());
            }
        }
    }

    let mut roots: Vec<String> = set.into_iter().collect();
    roots.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    roots
}

fn find_hard_path_end(s: &str, quote: Option<char>) -> usize {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let ch = s[i..].chars().next().unwrap();
        if let Some(q) = quote {
            if ch == q || matches!(ch, '\n' | '\r') {
                return i;
            }
        } else {
            if matches!(ch, '\'' | '"' | '\n' | '\r' | ',' | ';' | ')' | ']') {
                return i;
            }
            if ch == ':' && s[i + 1..].starts_with(char::is_whitespace) {
                return i;
            }
        }
        i += ch.len_utf8();
    }
    s.len()
}

fn path_replacement(candidate: &str) -> &str {
    let trimmed = candidate.trim_end_matches(|c: char| c == '/' || c.is_whitespace());
    let base = trimmed.rsplit('/').next().unwrap_or("");
    if base.is_empty() {
        "<path>"
    } else {
        base
    }
}

fn strip_known_root_paths(msg: &str, roots: &[String]) -> String {
    let mut current = msg.to_string();
    for root in roots {
        if !current.contains(root.as_str()) {
            continue;
        }
        let mut out = String::with_capacity(current.len());
        let mut rest = current.as_str();
        while let Some(idx) = rest.find(root.as_str()) {
            let before = &rest[..idx];
            let prev_char = before.chars().last().or_else(|| out.chars().last());
            let is_start = match prev_char {
                None => true,
                Some(c) => {
                    c.is_whitespace() || matches!(c, '\'' | '"' | '(' | '[' | ':' | '=' | ',' | ';')
                }
            };
            let tail = &rest[idx..];
            let after_root = &tail[root.len()..];
            let boundary_ok = after_root.is_empty()
                || after_root.starts_with('/')
                || after_root.starts_with(|c: char| {
                    c.is_whitespace() || matches!(c, '\'' | '"' | ')' | ']' | ',' | ';' | ':')
                });

            if is_start && boundary_ok && !(prev_char == Some(':') && tail.starts_with("//")) {
                let quote = match prev_char {
                    Some('\'') => Some('\''),
                    Some('"') => Some('"'),
                    _ => None,
                };
                let end = find_hard_path_end(tail, quote);
                let matched = &tail[..end];
                let trimmed_len = matched
                    .trim_end_matches(|c: char| c.is_whitespace())
                    .len();
                let candidate = &matched[..trimmed_len];
                out.push_str(before);
                out.push_str(path_replacement(candidate));
                rest = &tail[trimmed_len..];
            } else {
                let step = idx + 1;
                out.push_str(&rest[..step]);
                rest = &rest[step..];
            }
        }
        out.push_str(rest);
        current = out;
    }
    current
}

fn strip_heuristic_paths(msg: &str) -> String {
    let mut out = String::with_capacity(msg.len());
    let mut rest = msg;
    while let Some(idx) = rest.find('/') {
        let before = &rest[..idx];
        let prev_char = before.chars().last().or_else(|| out.chars().last());
        let tail = &rest[idx..];

        // Preserve URLs such as `http://host/path` or `https://host/path` verbatim
        if prev_char == Some(':') && tail.starts_with("//") {
            let end = tail
                .find(|c: char| c.is_whitespace() || matches!(c, '\'' | '"' | ')' | ']' | ',' | ';'))
                .unwrap_or(tail.len());
            out.push_str(before);
            out.push_str(&tail[..end]);
            rest = &tail[end..];
            continue;
        }

        let is_token_start = match prev_char {
            None => true,
            Some(c) => c.is_whitespace() || matches!(c, '\'' | '"' | '(' | '[' | ':' | '='),
        };
        if is_token_start {
            let quote = match prev_char {
                Some('\'') => Some('\''),
                Some('"') => Some('"'),
                _ => None,
            };
            let end = if let Some(q) = quote {
                find_hard_path_end(tail, Some(q))
            } else {
                // Unquoted: capture all directory segments (even with spaces) up to the last `/`
                // before the next hard delimiter, then capture the filename component cleanly.
                let hard_end = find_hard_path_end(tail, None);
                let span = &tail[..hard_end];
                if let Some(last_slash) = span.rfind('/') {
                    if last_slash > 0 {
                        let after_last = &span[last_slash + 1..];
                        // If the remainder up to hard_end is a filename (e.g. `part 01.rar`) without
                        // multi-word prose, include the entire filename; otherwise stop at first space.
                        let trimmed_after = after_last.trim_end();
                        let looks_like_spaced_filename = !trimmed_after.is_empty()
                            && trimmed_after.contains('.')
                            && trimmed_after.split_whitespace().count() <= 4;
                        if looks_like_spaced_filename {
                            last_slash + 1 + trimmed_after.len()
                        } else {
                            let fname_end = after_last
                                .find(char::is_whitespace)
                                .unwrap_or(after_last.len());
                            last_slash + 1 + fname_end
                        }
                    } else {
                        span.find(char::is_whitespace).unwrap_or(span.len())
                    }
                } else {
                    span.find(char::is_whitespace).unwrap_or(span.len())
                }
            };

            let candidate = &tail[..end];
            // Treat as a local absolute path when it has at least 2 path segments (`/dir/file`)
            if candidate.len() > 1 && candidate[1..].contains('/') {
                out.push_str(before);
                let trimmed = candidate.trim_end_matches('/');
                let basename = trimmed.rsplit('/').next().unwrap_or("");
                if !basename.is_empty() {
                    out.push_str(basename);
                } else {
                    out.push_str("<path>");
                }
                rest = &tail[end..];
                continue;
            }
        }
        out.push_str(&rest[..=idx]);
        rest = &rest[idx + 1..];
    }
    out.push_str(rest);
    out
}

fn resolve_job_target_dir(cfg: &Config, category: &str) -> (PathBuf, bool) {
    if let Some(cat) = cfg
        .categories
        .iter()
        .find(|c| c.name.eq_ignore_ascii_case(category))
    {
        resolve_category_dir(&cfg.complete_dir, &cat.dir)
    } else if let Some(def) = cfg.categories.iter().find(|c| c.name == "*") {
        resolve_category_dir(&cfg.complete_dir, &def.dir)
    } else {
        (cfg.complete_dir.clone(), false)
    }
}

/// Publish directory atomically on same FS, or copy-to-temp-then-rename across filesystems.
/// Checks `cancel` between 4 MiB copy chunks and right before final rename; cleans up the sibling
/// temporary directory on cancellation or error so `dest_dir` is never partially created.
fn publish_directory(
    src_dir: &Path,
    dest_dir: &Path,
    force_cross_fs: bool,
    cancel: &AtomicBool,
) -> Result<()> {
    if cancel.load(Ordering::Relaxed) {
        return Err(NzbError::Cancelled);
    }
    if !force_cross_fs && std::fs::rename(src_dir, dest_dir).is_ok() {
        return Ok(());
    }
    // Cross-volume fallback: copy into sibling temp dir, then atomic rename into final dest_dir
    let parent = dest_dir.parent().unwrap_or_else(|| Path::new("."));
    let tmp_name = format!(
        "._nzbrush_tmp_{}",
        dest_dir
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "pub".into())
    );
    let tmp_dest = parent.join(tmp_name);
    if tmp_dest.exists() {
        let _ = std::fs::remove_dir_all(&tmp_dest);
    }
    if let Err(err) = copy_dir_recursive_cancellable(src_dir, &tmp_dest, cancel) {
        let _ = std::fs::remove_dir_all(&tmp_dest);
        return Err(err);
    }
    if cancel.load(Ordering::Relaxed) {
        let _ = std::fs::remove_dir_all(&tmp_dest);
        return Err(NzbError::Cancelled);
    }
    if let Err(err) = std::fs::rename(&tmp_dest, dest_dir) {
        let _ = std::fs::remove_dir_all(&tmp_dest);
        return Err(err.into());
    }
    let _ = std::fs::remove_dir_all(src_dir);
    Ok(())
}

fn collect_empty_subdirs(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    let mut has_entries = false;
    for entry in std::fs::read_dir(dir)? {
        has_entries = true;
        let p = entry?.path();
        if p.is_dir() && !p.is_symlink() {
            collect_empty_subdirs(root, &p, out)?;
        }
    }
    if !has_entries && dir != root {
        if let Ok(rel) = dir.strip_prefix(root) {
            out.push(rel.to_path_buf());
        }
    }
    Ok(())
}

fn move_dir_contents(
    src_dir: &Path,
    dest_dir: &Path,
    nzo_id: &str,
    force_cross_fs: bool,
    cancel: &AtomicBool,
) -> Result<Vec<PathBuf>> {
    if cancel.load(Ordering::Relaxed) {
        return Err(NzbError::Cancelled);
    }

    let tmp_root = dest_dir.join(format!(
        "._nzbrush_tmp_flat_{}",
        nzbrush_core::nzb::sanitize_filename(nzo_id)
    ));
    if tmp_root.exists() {
        let _ = std::fs::remove_dir_all(&tmp_root);
    }

    let files = collect_files_recursive(src_dir)?;
    let mut empty_dirs = Vec::new();
    collect_empty_subdirs(src_dir, src_dir, &mut empty_dirs)?;

    let mut published: Vec<PathBuf> = Vec::with_capacity(files.len());
    let mut cross_fs_files: Vec<(PathBuf, PathBuf)> = Vec::new();

    for src in files {
        if cancel.load(Ordering::Relaxed) {
            return Err(NzbError::Cancelled);
        }
        let rel = src.strip_prefix(src_dir).unwrap_or(&src).to_path_buf();
        if !force_cross_fs {
            let target = unique_file_path(&dest_dir.join(&rel));
            if let Some(p) = target.parent() {
                std::fs::create_dir_all(p)?;
            }
            if std::fs::rename(&src, &target).is_ok() {
                published.push(target);
                continue;
            }
        }
        cross_fs_files.push((src, rel));
    }

    if !cross_fs_files.is_empty() {
        // Stage all cross-volume files into a deterministic job-scoped hidden temp directory
        // inside `dest_dir` first so a mid-copy shutdown cleans up completely with zero partial
        // files in `dest_dir`, and any leftover temp dir from a hard crash is purged on retry.
        if tmp_root.exists() {
            let _ = std::fs::remove_dir_all(&tmp_root);
        }
        std::fs::create_dir_all(&tmp_root)?;
        let mut staged: Vec<(PathBuf, PathBuf, PathBuf)> = Vec::with_capacity(cross_fs_files.len());
        for (src, rel) in cross_fs_files {
            let tmp_path = tmp_root.join(&rel);
            if let Some(p) = tmp_path.parent() {
                if let Err(e) = std::fs::create_dir_all(p) {
                    let _ = std::fs::remove_dir_all(&tmp_root);
                    return Err(e.into());
                }
            }
            if let Err(err) = copy_file_cancellable(&src, &tmp_path, cancel) {
                let _ = std::fs::remove_dir_all(&tmp_root);
                return Err(err);
            }
            staged.push((src, tmp_path, rel));
        }
        if cancel.load(Ordering::Relaxed) {
            let _ = std::fs::remove_dir_all(&tmp_root);
            return Err(NzbError::Cancelled);
        }
        for (src, tmp_path, rel) in staged {
            let target = unique_file_path(&dest_dir.join(&rel));
            if let Some(p) = target.parent() {
                if let Err(err) = std::fs::create_dir_all(p) {
                    let _ = std::fs::remove_dir_all(&tmp_root);
                    return Err(err.into());
                }
            }
            if let Err(err) = std::fs::rename(&tmp_path, &target) {
                let _ = std::fs::remove_dir_all(&tmp_root);
                return Err(err.into());
            }
            let _ = std::fs::remove_file(&src);
            published.push(target);
        }
        let _ = std::fs::remove_dir_all(&tmp_root);
    }

    for rel_dir in empty_dirs {
        let target_dir = dest_dir.join(&rel_dir);
        if !target_dir.exists() {
            std::fs::create_dir_all(&target_dir)?;
        }
    }

    published.sort();
    Ok(published)
}

fn copy_file_cancellable(src: &Path, dst: &Path, cancel: &AtomicBool) -> Result<()> {
    use std::io::{Read, Write};

    if cancel.load(Ordering::Relaxed) {
        return Err(NzbError::Cancelled);
    }
    let mut reader = std::fs::File::open(src)?;
    let src_meta = reader.metadata().ok();
    let mut writer = std::fs::File::create(dst)?;
    let mut buf = vec![0u8; 4 * 1024 * 1024];
    loop {
        if cancel.load(Ordering::Relaxed) {
            drop(writer);
            let _ = std::fs::remove_file(dst);
            return Err(NzbError::Cancelled);
        }
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n])?;
    }
    if let Some(ref meta) = src_meta {
        let _ = writer.set_permissions(meta.permissions());
    }
    if let Some(mtime) = src_meta.as_ref().and_then(|m| m.modified().ok()) {
        let _ = writer.set_modified(mtime);
    }
    Ok(())
}

fn copy_dir_recursive_cancellable(src: &Path, dst: &Path, cancel: &AtomicBool) -> Result<()> {
    if cancel.load(Ordering::Relaxed) {
        return Err(NzbError::Cancelled);
    }
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        if cancel.load(Ordering::Relaxed) {
            return Err(NzbError::Cancelled);
        }
        let entry = entry?;
        let sp = entry.path();
        let dp = dst.join(entry.file_name());
        if sp.is_dir() {
            copy_dir_recursive_cancellable(&sp, &dp, cancel)?;
        } else {
            copy_file_cancellable(&sp, &dp, cancel)?;
        }
    }
    Ok(())
}

fn unique_dir_path(base: &Path) -> PathBuf {
    if !base.exists() {
        return base.to_path_buf();
    }
    let parent = base.parent().unwrap_or_else(|| Path::new("."));
    let name = base
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "job".into());
    for i in 1..10_000 {
        let cand = parent.join(format!("{name}.{i}"));
        if !cand.exists() {
            return cand;
        }
    }
    parent.join(format!("{name}.{}", uuid::Uuid::new_v4().simple()))
}

fn unique_file_path(base: &Path) -> PathBuf {
    if !base.exists() {
        return base.to_path_buf();
    }
    let parent = base.parent().unwrap_or_else(|| Path::new("."));
    let stem = base
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".into());
    let ext = base
        .extension()
        .map(|s| format!(".{}", s.to_string_lossy()))
        .unwrap_or_default();
    for i in 1..10_000 {
        let cand = parent.join(format!("{stem}.{i}{ext}"));
        if !cand.exists() {
            return cand;
        }
    }
    base.to_path_buf()
}

fn find_par2_files(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    if !dir.exists() {
        return Ok(out);
    }
    for entry in std::fs::read_dir(dir)? {
        let p = entry?.path();
        if p.is_file() {
            let lower = p
                .file_name()
                .map(|s| s.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            if lower.ends_with(".par2") {
                out.push(p);
            }
        }
    }
    out.sort();
    Ok(out)
}

fn find_sfv_files(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    if !dir.exists() {
        return Ok(out);
    }
    for entry in std::fs::read_dir(dir)? {
        let p = entry?.path();
        if p.is_file() {
            let lower = p
                .file_name()
                .map(|s| s.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            if lower.ends_with(".sfv") {
                out.push(p);
            }
        }
    }
    out.sort();
    Ok(out)
}

/// Verify files listed in `.sfv` files.
fn verify_sfv_files(dir: &Path, sfv_paths: &[PathBuf]) -> Result<usize> {
    let mut verified = 0usize;
    for sfv in sfv_paths {
        let text = std::fs::read_to_string(sfv)?;
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with(';') {
                continue;
            }
            if let Some((fname, hex_crc)) = trimmed.rsplit_once(|c: char| c.is_whitespace()) {
                let expected = u32::from_str_radix(hex_crc.trim(), 16)
                    .map_err(|_| NzbError::Integrity(format!("Invalid SFV CRC line: {trimmed}")))?;
                let fpath = dir.join(fname.trim());
                if !fpath.exists() {
                    return Err(NzbError::Integrity(format!(
                        "SFV target missing: {}",
                        fname.trim()
                    )));
                }
                let bytes = std::fs::read(&fpath)?;
                let actual = crc32fast::hash(&bytes);
                if actual != expected {
                    return Err(NzbError::Integrity(format!(
                        "SFV CRC mismatch for '{}': expected {expected:08x}, got {actual:08x}",
                        fname.trim()
                    )));
                }
                verified += 1;
            }
        }
    }
    Ok(verified)
}

fn list_non_meta_files(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    if !dir.exists() {
        return Ok(out);
    }
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        for entry in std::fs::read_dir(&cur)? {
            let entry = entry?;
            let p = entry.path();
            let ft = entry.file_type()?;
            if ft.is_symlink() {
                continue;
            }
            let name = p
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            if name.starts_with("__nzbrush_")
                || name.starts_with("._nzbrush_")
                || name.starts_with("_UNPACK_")
                || name.starts_with("_PUBLISH_")
            {
                continue;
            }
            if ft.is_dir() {
                if !name.starts_with('.') {
                    stack.push(p);
                }
                continue;
            }
            if ft.is_file() {
                out.push(p);
            }
        }
    }
    out.sort();
    Ok(out)
}

fn append_broken_suffix(rel: &Path) -> PathBuf {
    let mut s = rel.as_os_str().to_os_string();
    if !rel
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("broken"))
    {
        s.push(".broken");
    }
    PathBuf::from(s)
}

fn collect_damaged_par2_paths(
    base_dir: &Path,
    vrep: &Par2VerifyReport,
    out: &mut HashSet<PathBuf>,
) {
    for f in &vrep.files {
        if f.unsafe_path {
            continue;
        }
        if f.valid_slices < f.total_slices {
            if let Some(ref src) = f.matched_source_path {
                if src.is_file() {
                    out.insert(src.clone());
                }
            }
            let normalized = f.filename.replace('\\', "/");
            let candidate = base_dir.join(&normalized);
            if candidate.is_file() {
                out.insert(candidate);
            }
        }
    }
}

enum NestedPar2Outcome {
    Ok,
    Failed(String),
}

/// Discover, verify, and repair any `.par2` sets extracted inside `unpack_staging` (grouped by
/// parent directory). Tracks `(dir, set_id)` in `processed_sets` so each inner PAR2 set is
/// processed at most once across recursive unpack rounds.
#[allow(clippy::too_many_arguments)]
async fn run_nested_par2_verify_and_repair(
    cfg: &Config,
    store: &Arc<StateStore>,
    job: &mut JobRecord,
    unpack_staging: &Path,
    processed_sets: &mut HashSet<(PathBuf, [u8; 16])>,
    par2_verify_reports: &mut Vec<Par2VerifyReport>,
    par2_repair_reports: &mut Vec<Par2RepairReport>,
    stages: &mut Vec<StageLogEntry>,
    partial_broken_reasons: &mut Vec<String>,
    partial_broken_pp_status: &mut i32,
    broken_output_files: &mut HashSet<PathBuf>,
    cancel: &Arc<AtomicBool>,
) -> Result<NestedPar2Outcome> {
    if cancel.load(Ordering::Relaxed) {
        return Err(NzbError::Cancelled);
    }

    let all_files = collect_files_recursive(unpack_staging)?;
    let mut par2_by_dir: BTreeMap<PathBuf, Vec<PathBuf>> = BTreeMap::new();
    for f in all_files {
        let lower = f
            .file_name()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if lower.ends_with(".par2") {
            let parent = f.parent().unwrap_or(unpack_staging).to_path_buf();
            par2_by_dir.entry(parent).or_default().push(f);
        }
    }

    if par2_by_dir.is_empty() {
        return Ok(NestedPar2Outcome::Ok);
    }

    let mut nested_actions: Vec<String> = Vec::new();
    for (dir, mut par2_paths) in par2_by_dir {
        if cancel.load(Ordering::Relaxed) {
            return Err(NzbError::Cancelled);
        }
        par2_paths.sort();
        let par2_paths_load = par2_paths.clone();
        let load_res = tokio::task::spawn_blocking(move || load_par2_files(&par2_paths_load))
            .await
            .map_err(|je| NzbError::Par2(format!("Nested PAR2 loader worker panicked: {je}")))?;
        let mut sets = match load_res {
            Ok(s) => s,
            Err(e) => {
                let msg = sanitize_error_paths_for_config(
                    &format!("Nested PAR2 load failed: {e}"),
                    cfg,
                );
                if cfg.keep_broken_archives {
                    let warn_msg = format!("{msg}; continuing due to keep_broken_archives");
                    nested_actions.push(warn_msg.clone());
                    let _ = store.record_warning("WARNING", &warn_msg);
                    partial_broken_reasons.push(msg);
                    *partial_broken_pp_status |= 1;
                    continue;
                }
                nested_actions.push(msg.clone());
                stages.push(StageLogEntry {
                    name: "Repair".into(),
                    actions: nested_actions,
                });
                return Ok(NestedPar2Outcome::Failed(msg));
            }
        };

        let mut set_ids: Vec<[u8; 16]> = sets
            .keys()
            .copied()
            .filter(|sid| !processed_sets.contains(&(dir.clone(), *sid)))
            .collect();
        if set_ids.is_empty() {
            continue;
        }
        set_ids.sort();

        let mut all_dir_sets_ok = true;
        let mut dir_rar_recovery_attempted = false;
        let full_md5 = cfg.par2_full_md5_verify;
        let multi_set = set_ids.len() > 1;
        let mut prepared_inner: Vec<([u8; 16], Par2Set, Par2VerifyReport)> =
            Vec::with_capacity(set_ids.len());
        let mut owned_by_set: HashMap<[u8; 16], Vec<PathBuf>> = HashMap::new();

        if multi_set {
            for &sid in &set_ids {
                if cancel.load(Ordering::Relaxed) {
                    return Err(NzbError::Cancelled);
                }
                processed_sets.insert((dir.clone(), sid));
                let set = sets.remove(&sid).unwrap();
                let dir_v = dir.clone();
                let cancel_v = Arc::clone(cancel);
                let (set, vrep) = tokio::task::spawn_blocking(move || {
                    let vrep = verify_par2_set_phase1_cancellable(
                        &set,
                        &dir_v,
                        None,
                        full_md5,
                        Some(&cancel_v),
                    )?;
                    Ok::<_, NzbError>((set, vrep))
                })
                .await
                .map_err(|je| NzbError::Par2(format!("Nested PAR2 verify worker panicked: {je}")))??;
                let owned = par2_report_owned_paths(&dir, &vrep);
                if !owned.is_empty() {
                    owned_by_set.insert(sid, owned);
                }
                prepared_inner.push((sid, set, vrep));
            }
        } else {
            for &sid in &set_ids {
                if cancel.load(Ordering::Relaxed) {
                    return Err(NzbError::Cancelled);
                }
                processed_sets.insert((dir.clone(), sid));
                let set = sets.remove(&sid).unwrap();
                let dir_v = dir.clone();
                let cancel_v = Arc::clone(cancel);
                let (set, vrep) = tokio::task::spawn_blocking(move || {
                    let vrep = verify_par2_set_cancellable(
                        &set,
                        &dir_v,
                        None,
                        full_md5,
                        Some(&cancel_v),
                    )?;
                    Ok::<_, NzbError>((set, vrep))
                })
                .await
                .map_err(|je| NzbError::Par2(format!("Nested PAR2 verify worker panicked: {je}")))??;
                prepared_inner.push((sid, set, vrep));
            }
        }

        for (sid, mut set, mut vrep) in prepared_inner {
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
                let dir_v = dir.clone();
                let cancel_v = Arc::clone(cancel);
                let (s2, v2) = tokio::task::spawn_blocking(move || {
                    verify_par2_set_phase2_cancellable(
                        &set,
                        &dir_v,
                        &mut vrep,
                        &exclude_extra,
                        Some(&cancel_v),
                    )?;
                    Ok::<_, NzbError>((set, vrep))
                })
                .await
                .map_err(|je| {
                    NzbError::Par2(format!("Nested PAR2 Phase 2 worker panicked: {je}"))
                })??;
                set = s2;
                vrep = v2;
            }

            nested_actions.push(format!(
                "Nested PAR2 set {}: {}/{} slices valid (reread={}B)",
                &vrep.set_id[..8],
                vrep.valid_slices,
                vrep.total_slices,
                vrep.disk_reread_bytes
            ));

            if vrep.needs_repair {
                // If nested PAR2 alone lacks blocks, try nested RAR RR / `.rev` if present.
                if !vrep.repairable && !dir_rar_recovery_attempted {
                    let dir_files = list_non_meta_files(&dir)?;
                    let rar_cands = collect_rar_candidates(&dir_files);
                    let has_rev = dir_files.iter().any(|p| is_rar_rev_file(p));
                    if has_rev || !rar_cands.is_empty() {
                        dir_rar_recovery_attempted = true;
                        let rrep = run_rar_recovery_in_dir(&dir, rar_cands, cancel).await?;
                        if rrep.did_repair() {
                            for act in &rrep.actions {
                                nested_actions.push(sanitize_error_paths_for_config(act, cfg));
                            }
                            let mut exclude_extra: HashSet<PathBuf> = HashSet::new();
                            for (other_sid, paths) in &owned_by_set {
                                if *other_sid != sid {
                                    exclude_extra.extend(paths.iter().cloned());
                                }
                            }
                            let dir_v2 = dir.clone();
                            let cancel_v2 = Arc::clone(cancel);
                            let (re_set, re_vrep) = tokio::task::spawn_blocking(move || {
                                let rv = verify_par2_set_with_exclusions_cancellable(
                                    &set,
                                    &dir_v2,
                                    None,
                                    full_md5,
                                    &exclude_extra,
                                    Some(&cancel_v2),
                                )?;
                                Ok::<_, NzbError>((set, rv))
                            })
                            .await
                            .map_err(|je| {
                                NzbError::Par2(format!("Nested PAR2 verify worker panicked: {je}"))
                            })??;
                            set = re_set;
                            vrep = re_vrep;
                        }
                    }
                }

                if vrep.needs_repair && !vrep.repairable {
                    let msg = format!(
                        "Nested PAR2 repair failed for set {}: need {} blocks, only {} available",
                        &vrep.set_id[..8],
                        vrep.missing_or_damaged_slices,
                        vrep.available_recovery_slices
                    );
                    if cfg.keep_broken_archives {
                        let warn_msg = format!("{msg}; continuing due to keep_broken_archives");
                        nested_actions.push(warn_msg.clone());
                        let _ = store.record_warning("WARNING", &warn_msg);
                        partial_broken_reasons.push(msg);
                        *partial_broken_pp_status |= 1;
                        collect_damaged_par2_paths(&dir, &vrep, broken_output_files);
                        par2_verify_reports.push(vrep);
                        all_dir_sets_ok = false;
                        continue;
                    }
                    nested_actions.push(msg.clone());
                    stages.push(StageLogEntry {
                        name: "Repair".into(),
                        actions: nested_actions,
                    });
                    par2_verify_reports.push(vrep);
                    return Ok(NestedPar2Outcome::Failed(msg));
                }

                if vrep.needs_repair {
                    if job.status != JobStatus::Repairing {
                        job.status = JobStatus::Repairing;
                        let _ = store.update_job(job);
                    }
                    let dir_rep = dir.clone();
                    let par2_inplace = cfg.par2_inplace;
                    let par2_threads = cfg.par2_threads;
                    let par2_memory_mb = cfg.par2_memory_mb;
                    let cancel_rep = Arc::clone(cancel);
                    let (repaired_vrep, rrep) = tokio::task::spawn_blocking(move || {
                        let rrep = repair_par2_set_cancellable(
                            &set,
                            &dir_rep,
                            &vrep,
                            par2_inplace,
                            par2_threads,
                            par2_memory_mb,
                            Some(&cancel_rep),
                        )?;
                        Ok::<_, NzbError>((vrep, rrep))
                    })
                    .await
                    .map_err(|je| {
                        NzbError::Par2(format!("Nested PAR2 repair worker panicked: {je}"))
                    })??;
                    if job.status != JobStatus::Unpacking {
                        job.status = JobStatus::Unpacking;
                        let _ = store.update_job(job);
                    }
                    vrep = repaired_vrep;
                    let total_read_bytes =
                        vrep.disk_reread_bytes.saturating_add(rrep.disk_read_bytes);
                    if rrep.repaired_slices == 0 && !rrep.repaired_files.is_empty() {
                        nested_actions.push(format!(
                            "Nested PAR2 reconstructed/realigned {:?} (0 recovery slices needed, repair_read={}B, total_reread={}B)",
                            rrep.repaired_files,
                            rrep.disk_read_bytes,
                            total_read_bytes
                        ));
                    } else {
                        nested_actions.push(format!(
                            "Nested PAR2 repaired {} slice(s) in-place={} across {:?} (repair_read={}B, total_reread={}B)",
                            rrep.repaired_slices,
                            rrep.in_place,
                            rrep.repaired_files,
                            rrep.disk_read_bytes,
                            total_read_bytes
                        ));
                    }
                    par2_repair_reports.push(rrep);
                }
            }

            par2_verify_reports.push(vrep);
        }

        // Remove verified/repaired nested `.par2` metadata files so they do not clutter published output.
        if all_dir_sets_ok && job.pp_level.as_i32() >= PostProcessLevel::Unpack.as_i32() {
            for p in &par2_paths {
                let _ = std::fs::remove_file(p);
            }
        }
    }

    if !nested_actions.is_empty() {
        stages.push(StageLogEntry {
            name: "Repair".into(),
            actions: nested_actions,
        });
    }

    Ok(NestedPar2Outcome::Ok)
}

async fn run_extract_in_blocking(
    arch: &Path,
    all_files: &[PathBuf],
    dest_dir: &Path,
    extract_opts: ExtractOptions,
    passwords: &[PasswordCandidate],
    cancel: &Arc<AtomicBool>,
) -> Result<ExtractOutcome> {
    let arch_c = arch.to_path_buf();
    let files_c = all_files.to_vec();
    let dest_c = dest_dir.to_path_buf();
    let passwords_c = passwords.to_vec();
    let cancel_c = Arc::clone(cancel);
    tokio::task::spawn_blocking(move || {
        extract_archive_set_with_options(
            &arch_c,
            &files_c,
            &dest_c,
            extract_opts,
            &passwords_c,
            Some(&cancel_c),
        )
    })
    .await
    .map_err(|je| NzbError::Archive(format!("Unpack worker panicked: {je}")))?
}

async fn run_rar_recovery_in_dir(
    dir: &Path,
    candidate_files: Vec<PathBuf>,
    cancel: &Arc<AtomicBool>,
) -> Result<RarRecoveryReport> {
    if cancel.load(Ordering::Relaxed) {
        return Err(NzbError::Cancelled);
    }
    let dir_c = dir.to_path_buf();
    let cancel_c = Arc::clone(cancel);
    tokio::task::spawn_blocking(move || {
        attempt_rar_recovery(&dir_c, &candidate_files, Some(&cancel_c))
    })
    .await
    .map_err(|je| NzbError::Archive(format!("RAR recovery worker panicked: {je}")))?
}

fn is_rar_candidate_file(path: &Path) -> bool {
    if is_rar_rev_file(path) {
        return false;
    }
    let lower = path
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if lower.ends_with(".rar") {
        return true;
    }
    if lower.len() > 4 {
        let b = lower.as_bytes();
        let dot = lower.len() - 4;
        if b[dot] == b'.'
            && b[dot + 1] == b'r'
            && b[dot + 2].is_ascii_digit()
            && b[dot + 3].is_ascii_digit()
        {
            return true;
        }
    }
    matches!(
        detect_archive_format(path),
        Some(ArchiveFormat::Rar4 | ArchiveFormat::Rar5)
    )
}

fn collect_rar_candidates(files: &[PathBuf]) -> Vec<PathBuf> {
    files
        .iter()
        .filter(|p| is_rar_candidate_file(p))
        .cloned()
        .collect()
}

fn extract_rev_base_stem(path: &Path) -> Option<String> {
    if !is_rar_rev_file(path) {
        return None;
    }
    let lower = path
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let without_rev = lower.strip_suffix(".rev")?;
    if let Some(idx) = without_rev.rfind(".part") {
        let num = &without_rev[idx + 5..];
        if !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit()) {
            return Some(without_rev[..idx].to_string());
        }
    }
    if let Some(idx) = without_rev.rfind('.') {
        let num = &without_rev[idx + 1..];
        if !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit()) {
            return Some(without_rev[..idx].to_string());
        }
    }
    Some(without_rev.to_string())
}

fn extract_rar_entrypoint_stem(path: &Path) -> Option<String> {
    let lower = path
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let without_rar = lower.strip_suffix(".rar")?;
    if let Some(idx) = without_rar.rfind(".part") {
        let num = &without_rar[idx + 5..];
        if !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit()) {
            return Some(without_rar[..idx].to_string());
        }
    }
    Some(without_rar.to_string())
}

fn needs_pre_unpack_rar_recovery(files: &[PathBuf], entrypoints: &[PathBuf]) -> bool {
    // 1. Any `.rar` file whose magic signature itself is corrupted (unrecognized by magic probe).
    let has_corrupt_header_rar = files.iter().any(|p| {
        let lower = p
            .file_name()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        lower.ends_with(".rar") && detect_archive_format(p).is_none()
    });
    if has_corrupt_header_rar {
        return true;
    }

    // 2. Any `.rev` volume whose archive set is missing its first `.rar` entrypoint.
    let ep_stems: HashSet<String> = entrypoints
        .iter()
        .filter(|p| {
            matches!(
                detect_archive_format(p),
                Some(ArchiveFormat::Rar4 | ArchiveFormat::Rar5)
            )
        })
        .filter_map(|p| extract_rar_entrypoint_stem(p))
        .collect();

    files
        .iter()
        .filter_map(|p| extract_rev_base_stem(p))
        .any(|stem| !ep_stems.contains(&stem))
}

/// Find archive entrypoints (skipping non-first RAR volumes so each multi-volume set is unpacked once).
fn find_archive_entrypoints(files: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut seen_rar_sets: HashSet<String> = HashSet::new();
    for f in files {
        let Some(fmt) = detect_archive_format(f) else {
            continue;
        };
        match fmt {
            ArchiveFormat::Rar4 | ArchiveFormat::Rar5 => {
                if is_first_rar_volume(f) {
                    let key = f.to_string_lossy().into_owned();
                    if seen_rar_sets.insert(key) {
                        out.push(f.clone());
                    }
                }
            }
            _ => out.push(f.clone()),
        }
    }
    out
}

/// Stage `src` at `dest` via hard link first (zero data copy and zero extra disk allocation on
/// same-volume filesystems such as ext4, XFS, NTFS, and APFS while keeping `src` intact for safe
/// retry if a later post-processing step fails), falling back to `std::fs::copy` only when hard
/// linking is unsupported (e.g., exFAT/FAT32 or cross-device).
fn stage_file_hardlink_or_copy(src: &Path, dest: &Path) -> std::io::Result<()> {
    match std::fs::hard_link(src, dest) {
        Ok(()) => Ok(()),
        Err(_) => {
            std::fs::copy(src, dest)?;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_error_paths_strips_local_paths_and_preserves_messages() {
        assert_eq!(
            sanitize_error_paths("Failed opening '/private/tmp/nzb_test/work/sample.bin': denied"),
            "Failed opening 'sample.bin': denied"
        );
        assert_eq!(
            sanitize_error_paths("Download failed - Not on your server(s)"),
            "Download failed - Not on your server(s)"
        );
        assert_eq!(
            sanitize_error_paths("Unpacking failed, archive requires a password"),
            "Unpacking failed, archive requires a password"
        );
        assert_eq!(
            sanitize_error_paths("Fetch failed from https://indexer.local/api/nzb/123"),
            "Fetch failed from https://indexer.local/api/nzb/123"
        );
    }

    #[test]
    fn sanitize_error_paths_with_spaces_leaks_zero_path_prefix() {
        let root = Path::new("/Users/alice/My Downloads/incomplete");
        let quoted =
            "Unpack failed on '/Users/alice/My Downloads/incomplete/job 1/part 01.rar': corrupt";
        let clean_quoted = sanitize_error_paths_with_roots(quoted, &[root]);
        assert_eq!(clean_quoted, "Unpack failed on 'part 01.rar': corrupt");
        assert!(!clean_quoted.contains("Users"));
        assert!(!clean_quoted.contains("Downloads"));
        assert!(!clean_quoted.contains("incomplete"));
        assert!(!clean_quoted.contains("job 1"));

        let unquoted =
            "Cannot open /Users/alice/My Downloads/incomplete/job 1/part 01.rar: permission denied";
        let clean_unquoted = sanitize_error_paths_with_roots(unquoted, &[root]);
        assert_eq!(clean_unquoted, "Cannot open part 01.rar: permission denied");
        assert!(!clean_unquoted.contains("Downloads"));
        assert!(!clean_unquoted.contains("incomplete"));

        // Even without passing the root explicitly, heuristic fallback must strip space-containing prefixes!
        let clean_fallback_quoted = sanitize_error_paths(quoted);
        assert_eq!(clean_fallback_quoted, "Unpack failed on 'part 01.rar': corrupt");
        let clean_fallback_unquoted = sanitize_error_paths(unquoted);
        assert_eq!(clean_fallback_unquoted, "Cannot open part 01.rar: permission denied");
        assert!(!clean_fallback_unquoted.contains("Downloads"));
        assert!(!clean_fallback_unquoted.contains("incomplete"));
    }

    #[test]
    fn stage_file_hardlink_or_copy_shares_inode_and_preserves_source_on_cleanup() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("orig.bin");
        let staged = dir.path().join("staging").join("dest.bin");
        let payload = b"hardlink-zero-copy-publish-payload";
        std::fs::write(&src, payload).unwrap();
        std::fs::create_dir_all(staged.parent().unwrap()).unwrap();

        stage_file_hardlink_or_copy(&src, &staged).unwrap();
        assert_eq!(std::fs::read(&staged).unwrap(), payload);

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let m_src = std::fs::metadata(&src).unwrap();
            let m_dst = std::fs::metadata(&staged).unwrap();
            assert_eq!(m_src.ino(), m_dst.ino(), "staged file should hard-link same inode");
            assert_eq!(m_dst.nlink(), 2, "hard-linked file should have link count 2");
        }

        // Removing staging leaves original intact for safe retry.
        std::fs::remove_dir_all(staged.parent().unwrap()).unwrap();
        assert_eq!(std::fs::read(&src).unwrap(), payload);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(std::fs::metadata(&src).unwrap().nlink(), 1);
        }
    }

    #[test]
    fn cross_device_publish_cancels_cleanly_without_partial_or_duplicate_output() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        let complete = dir.path().join("complete");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(&complete).unwrap();

        let payload = vec![0x5Au8; 16 * 1024 * 1024];
        std::fs::write(src.join("big.bin"), &payload).unwrap();

        // 1) Pre-cancelled cross-device publish must abort immediately and leave zero artifacts.
        let cancel = AtomicBool::new(true);
        let dest = complete.join("xdev_job");
        let err = publish_directory(&src, &dest, true, &cancel).unwrap_err();
        assert!(matches!(err, NzbError::Cancelled));
        assert!(!dest.exists(), "cancelled publish must not create dest");
        assert!(
            !complete.join("._nzbrush_tmp_xdev_job").exists(),
            "cancelled publish must remove sibling temp dir"
        );
        assert!(src.join("big.bin").exists(), "source must remain intact for retry");

        // 2) Subsequent uncancelled publish succeeds cleanly to the exact original name (no `.1`).
        cancel.store(false, Ordering::Relaxed);
        publish_directory(&src, &dest, true, &cancel).unwrap();
        assert!(dest.join("big.bin").exists());
        assert!(!complete.join("xdev_job.1").exists());
        assert_eq!(std::fs::read(dest.join("big.bin")).unwrap().len(), payload.len());
    }

    #[test]
    fn move_dir_contents_removes_orphaned_job_temp_dir_from_prior_crash() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        let dest = dir.path().join("complete_flat");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(&dest).unwrap();

        let nzo_id = "nzo_crash_retry_43";
        let orphan_tmp = dest.join(format!("._nzbrush_tmp_flat_{nzo_id}"));
        std::fs::create_dir_all(&orphan_tmp).unwrap();
        std::fs::write(orphan_tmp.join("partial.bin"), b"stale-partial-data").unwrap();
        assert!(orphan_tmp.exists());

        std::fs::write(src.join("movie.mkv"), b"complete-payload").unwrap();

        let cancel = AtomicBool::new(false);
        let published = move_dir_contents(&src, &dest, nzo_id, true, &cancel).unwrap();
        assert!(
            !orphan_tmp.exists(),
            "stale deterministic flat temp dir must be cleaned up on retry"
        );
        assert_eq!(published, vec![dest.join("movie.mkv")]);
        assert_eq!(std::fs::read(dest.join("movie.mkv")).unwrap(), b"complete-payload");
    }

    #[test]
    fn move_dir_contents_cleans_temp_dir_on_rename_error_and_preserves_empty_subdirs() {
        // 1) Error during final rename loop cleans up temp dir cleanly.
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src_err");
        let dest = dir.path().join("dest_err");
        std::fs::create_dir_all(src.join("blocked")).unwrap();
        std::fs::create_dir_all(&dest).unwrap();
        std::fs::write(src.join("blocked").join("item.bin"), b"payload").unwrap();
        // Regular file at `dest/blocked` forces `create_dir_all(dest/blocked)` to fail.
        std::fs::write(dest.join("blocked"), b"not-a-dir").unwrap();

        let nzo_id = "nzo_err_44";
        let cancel = AtomicBool::new(false);
        let res = move_dir_contents(&src, &dest, nzo_id, true, &cancel);
        assert!(res.is_err());
        assert!(
            !dest.join(format!("._nzbrush_tmp_flat_{nzo_id}")).exists(),
            "temp dir must be removed on final-loop failure"
        );

        // 2) Empty subdirectories in `src` are preserved in `dest` without polluting file list.
        let src2 = dir.path().join("src_empty_sub");
        let dest2 = dir.path().join("dest_empty_sub");
        std::fs::create_dir_all(src2.join("extras").join("empty_leaf")).unwrap();
        std::fs::create_dir_all(&dest2).unwrap();
        std::fs::write(src2.join("main.bin"), b"data").unwrap();

        let published = move_dir_contents(&src2, &dest2, "nzo_empty_44", true, &cancel).unwrap();
        assert_eq!(published, vec![dest2.join("main.bin")]);
        assert!(dest2.join("extras").join("empty_leaf").is_dir());
    }

    #[test]
    fn move_dir_contents_returns_only_newly_published_files_excluding_existing() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("shared_category");
        std::fs::create_dir_all(dest.join("prior_job")).unwrap();
        std::fs::write(dest.join("unrelated.mkv"), b"other-job").unwrap();
        std::fs::write(dest.join("prior_job").join("old.nfo"), b"old-nfo").unwrap();
        std::fs::write(dest.join("dup.txt"), b"existing-dup").unwrap();

        // Cross-device mode (`force_cross_fs = true`)
        let src_xdev = dir.path().join("src_xdev");
        std::fs::create_dir_all(src_xdev.join("subs")).unwrap();
        std::fs::write(src_xdev.join("new_ep.mkv"), b"new-video").unwrap();
        std::fs::write(src_xdev.join("subs").join("en.srt"), b"subtitles").unwrap();
        std::fs::write(src_xdev.join("dup.txt"), b"incoming-dup").unwrap();

        let cancel = AtomicBool::new(false);
        let published = move_dir_contents(&src_xdev, &dest, "nzo_flat_45a", true, &cancel).unwrap();
        let mut expected = vec![
            dest.join("dup.1.txt"),
            dest.join("new_ep.mkv"),
            dest.join("subs").join("en.srt"),
        ];
        expected.sort();
        assert_eq!(published, expected);
        assert_eq!(std::fs::read(dest.join("unrelated.mkv")).unwrap(), b"other-job");
        assert_eq!(std::fs::read(dest.join("dup.txt")).unwrap(), b"existing-dup");
        assert_eq!(std::fs::read(dest.join("dup.1.txt")).unwrap(), b"incoming-dup");

        // Same-filesystem mode (`force_cross_fs = false`)
        let src_same = dir.path().join("src_same");
        std::fs::create_dir_all(&src_same).unwrap();
        std::fs::write(src_same.join("same_fs.mkv"), b"same-fs-video").unwrap();

        let published_same =
            move_dir_contents(&src_same, &dest, "nzo_flat_45b", false, &cancel).unwrap();
        assert_eq!(published_same, vec![dest.join("same_fs.mkv")]);
    }

    #[test]
    fn copy_file_cancellable_preserves_permissions_and_mtime() {
        use std::time::{Duration, UNIX_EPOCH};

        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("source.sh");
        let dst = dir.path().join("copied.sh");
        std::fs::write(&src, b"#!/bin/sh\necho ok\n").unwrap();

        let target_mtime = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        {
            let f = std::fs::OpenOptions::new().write(true).open(&src).unwrap();
            f.set_modified(target_mtime).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                f.set_permissions(std::fs::Permissions::from_mode(0o751))
                    .unwrap();
            }
        }

        let cancel = AtomicBool::new(false);
        copy_file_cancellable(&src, &dst, &cancel).unwrap();

        assert_eq!(std::fs::read(&dst).unwrap(), b"#!/bin/sh\necho ok\n");
        let dst_meta = std::fs::metadata(&dst).unwrap();
        let dst_mtime = dst_meta.modified().unwrap();
        assert_eq!(
            dst_mtime.duration_since(UNIX_EPOCH).unwrap().as_secs(),
            target_mtime.duration_since(UNIX_EPOCH).unwrap().as_secs(),
            "copied file must preserve modification time"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                dst_meta.permissions().mode() & 0o777,
                0o751,
                "copied file must preserve unix mode bits"
            );
        }
    }
}
