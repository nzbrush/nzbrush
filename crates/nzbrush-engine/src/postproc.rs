use crate::fault::FaultInjector;
use crate::scripts::run_post_proc_script;
use nzbrush_core::archive::{
    detect_archive_format, extract_archive_set, is_first_rar_volume, resolve_password_candidates,
    ArchiveFormat, ExtractOutcome, ExtractReport,
};
use nzbrush_core::category::{resolve_category_dir};
use nzbrush_core::config::{
    Config, EncryptedArchivePolicy, PostProcessLevel, UnwantedExtAction,
};
use nzbrush_core::error::{NzbError, Result};
use nzbrush_core::nzb::extract_braced_password;
use nzbrush_core::par2::{
    load_par2_files, repair_par2_set_with_limits, verify_par2_set, Par2RepairReport,
    Par2VerifyReport, StreamingPar2Verifier,
};
use nzbrush_core::sorting::{
    assert_within_allowed_roots, collect_files_recursive, plan_file_sort, run_cleanup_and_checks,
};
use nzbrush_core::state::{JobRecord, ScriptLogRecord, StageLogEntry};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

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
    /// Returns number of new recovery volume files downloaded.
    async fn fetch_recovery_volumes(&self, target_set_id: [u8; 16], needed_slices: usize) -> Result<usize>;
}

/// Run the complete post-processing pipeline for a job.
#[allow(clippy::too_many_arguments)]
pub async fn run_post_processing<F: Par2VolumeFetcher>(
    cfg: &Config,
    job: &mut JobRecord,
    primary_group: &str,
    streaming_par2: Option<&StreamingPar2Verifier>,
    direct_unpack_report: Option<ExtractReport>,
    indexer_header_pw: Option<&str>,
    fetcher: &F,
    faults: &FaultInjector,
) -> Result<PostProcResult> {
    let mut stages: Vec<StageLogEntry> = Vec::new();
    let mut par2_verify_reports = Vec::new();
    let mut par2_repair_reports = Vec::new();
    let mut verified_ok = false;

    // Step 1: Verification & Repair (Level >= 1)
    if job.pp_level.as_i32() >= PostProcessLevel::Repair.as_i32() {
        let mut verify_actions = Vec::new();
        let par2_paths = find_par2_files(&job.work_dir)?;

        if !par2_paths.is_empty() {
            let mut sets = load_par2_files(&par2_paths)?;
            let mut set_ids: Vec<[u8; 16]> = sets.keys().copied().collect();
            set_ids.sort();

            let mut all_sets_ok = true;
            for sid in set_ids {
                let mut set = sets.remove(&sid).unwrap();
                let mut vrep = verify_par2_set(&set, &job.work_dir, streaming_par2)?;
                verify_actions.push(format!(
                    "PAR2 set {}: {}/{} slices valid (reread={}B)",
                    &vrep.set_id[..8],
                    vrep.valid_slices,
                    vrep.total_slices,
                    vrep.disk_reread_bytes
                ));

                if vrep.needs_repair {
                    // On-demand recovery volume fetch if we don't have enough recovery blocks yet
                    if !vrep.repairable {
                        let shortage = vrep
                            .missing_or_damaged_slices
                            .saturating_sub(vrep.available_recovery_slices);
                        let fetched = fetcher.fetch_recovery_volumes(sid, shortage).await?;
                        if fetched > 0 {
                            verify_actions.push(format!(
                                "Fetched {fetched} additional PAR2 recovery volume(s) on demand"
                            ));
                            let refreshed_paths = find_par2_files(&job.work_dir)?;
                            let refreshed_sets = load_par2_files(&refreshed_paths)?;
                            if let Some(updated) = refreshed_sets.get(&sid) {
                                set = updated.clone();
                                vrep = verify_par2_set(&set, &job.work_dir, None)?;
                            }
                        }
                    }

                    if !vrep.repairable {
                        let msg = format!(
                            "PAR2 repair failed for set {}: need {} blocks, only {} available",
                            &vrep.set_id[..8],
                            vrep.missing_or_damaged_slices,
                            vrep.available_recovery_slices
                        );
                        verify_actions.push(msg.clone());
                        stages.push(StageLogEntry {
                            name: "Repair".into(),
                            actions: verify_actions,
                        });
                        par2_verify_reports.push(vrep);
                        let script_log =
                            maybe_run_pp_script(
                                cfg,
                                job,
                                &job.work_dir,
                                1,
                                false,
                                &[],
                                primary_group,
                                faults,
                            )
                                .await;
                        return Ok(PostProcResult::Failed {
                            reason: msg,
                            stages,
                            script_log,
                        });
                    }

                    let rrep = repair_par2_set_with_limits(
                        &set,
                        &job.work_dir,
                        &vrep,
                        cfg.par2_inplace,
                        cfg.par2_threads,
                        cfg.par2_memory_mb,
                    )?;
                    verify_actions.push(format!(
                        "Repaired {} slice(s) in-place={} across {:?}",
                        rrep.repaired_slices, rrep.in_place, rrep.repaired_files
                    ));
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
                match verify_sfv_files(&job.work_dir, &sfv_files) {
                    Ok(count) => {
                        verified_ok = true;
                        verify_actions.push(format!("SFV verified {count} file(s)"));
                        stages.push(StageLogEntry {
                            name: "Verify".into(),
                            actions: verify_actions,
                        });
                    }
                    Err(e) => {
                        verify_actions.push(format!("SFV verification failed: {e}"));
                        stages.push(StageLogEntry {
                            name: "Verify".into(),
                            actions: verify_actions,
                        });
                        let script_log =
                            maybe_run_pp_script(
                                cfg,
                                job,
                                &job.work_dir,
                                1,
                                false,
                                &[],
                                primary_group,
                                faults,
                            )
                                .await;
                        return Ok(PostProcResult::Failed {
                            reason: format!("SFV verification failed: {e}"),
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

        let had_repair = !par2_repair_reports.is_empty();
        // Reuse Direct Unpack results ONLY if no PAR2 repair occurred and Direct Unpack succeeded cleanly
        if !had_repair {
            if let Some(du_rep) = direct_unpack_report {
                used_direct_unpack = true;
                extracted_any = true;
                for src in &du_rep.source_volumes {
                    archive_source_files.insert(src.clone());
                }
                unpack_actions.push(format!(
                    "Direct Unpack completed ({} file(s) extracted)",
                    du_rep.extracted_files.len()
                ));
            }
        } else if direct_unpack_report.is_some() {
            // Clean up any stale _UNPACK_ from pre-repair Direct Unpack
            let _ = std::fs::remove_dir_all(&unpack_staging);
            unpack_actions.push("Fell back from Direct Unpack after PAR2 repair".into());
        }

        if !used_direct_unpack {
            let work_files = list_non_meta_files(&job.work_dir)?;
            let first_archives = find_archive_entrypoints(&work_files);

            if !first_archives.is_empty() {
                std::fs::create_dir_all(&unpack_staging)?;
                for arch in first_archives {
                    match extract_archive_set(
                        &arch,
                        &work_files,
                        &unpack_staging,
                        cfg.flat_unpack,
                        &passwords,
                    )? {
                        ExtractOutcome::Success(rep) => {
                            extracted_any = true;
                            for src in &rep.source_volumes {
                                archive_source_files.insert(src.clone());
                            }
                            unpack_actions.push(format!(
                                "Unpacked {:?}: {} file(s) (pw_source={:?})",
                                rep.format,
                                rep.extracted_files.len(),
                                rep.used_password_source
                            ));
                        }
                        ExtractOutcome::WrongPassword { .. } => {
                            let _ = std::fs::remove_dir_all(&unpack_staging);
                            let msg = "Encrypted archive requires a valid password".to_string();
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
                                    let script_log = maybe_run_pp_script(
                                        cfg,
                                        job,
                                        &job.work_dir,
                                        2,
                                        false,
                                        &[],
                                        primary_group,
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
                            let msg = format!("Unpack failed: {err}");
                            unpack_actions.push(msg.clone());
                            stages.push(StageLogEntry {
                                name: "Unpack".into(),
                                actions: unpack_actions,
                            });
                            let script_log = maybe_run_pp_script(
                                cfg,
                                job,
                                &job.work_dir,
                                2,
                                false,
                                &[],
                                primary_group,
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

        // Recursive unpack of nested archives inside `_UNPACK_`
        if extracted_any && cfg.recursive_unpack && unpack_staging.exists() {
            for depth in 0..8 {
                let inner_files = collect_files_recursive(&unpack_staging)?;
                let nested = find_archive_entrypoints(&inner_files);
                if nested.is_empty() {
                    break;
                }
                let mut unpacked_round = false;
                for arch in nested {
                    let parent = arch.parent().unwrap_or(&unpack_staging).to_path_buf();
                    if let ExtractOutcome::Success(rep) = extract_archive_set(
                        &arch,
                        &inner_files,
                        &parent,
                        cfg.flat_unpack,
                        &passwords,
                    )? {
                        unpacked_round = true;
                        for src in &rep.source_volumes {
                            let _ = std::fs::remove_file(src);
                        }
                        unpack_actions.push(format!(
                            "Recursive unpack depth {}: {} file(s)",
                            depth + 1,
                            rep.extracted_files.len()
                        ));
                    }
                }
                if !unpacked_round {
                    break;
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

    // Gather files to publish
    let mut candidate_files: Vec<PathBuf> = Vec::new();
    if extracted_any && unpack_staging.exists() {
        candidate_files.extend(collect_files_recursive(&unpack_staging)?);
    }

    let work_files = list_non_meta_files(&job.work_dir)?;
    for f in work_files {
        let fname = f
            .file_name()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        let is_par2 = fname.ends_with(".par2");
        let is_archive = archive_source_files.contains(&f);

        if job.pp_level == PostProcessLevel::Delete {
            if is_par2 || is_archive {
                continue;
            }
        } else if job.pp_level == PostProcessLevel::Unpack {
            // Keep source archives in Level 2
            if is_par2 {
                continue;
            }
        }
        candidate_files.push(f);
    }

    // Apply Sorting, Deobfuscation & Magic-byte extension recovery
    let mut staged_files = Vec::new();
    for src in candidate_files {
        if !src.is_file() {
            continue;
        }
        let fsize = std::fs::metadata(&src).map(|m| m.len()).unwrap_or(0);
        let plan = plan_file_sort(&job.name, &job.category, &src, fsize, cfg);
        let dest = unique_file_path(&publish_staging.join(&plan.relative_output_path));
        if let Some(p) = dest.parent() {
            std::fs::create_dir_all(p)?;
        }
        std::fs::copy(&src, &dest)?;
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
                let script_log =
                    maybe_run_pp_script(
                        cfg,
                        job,
                        &job.work_dir,
                        3,
                        false,
                        &[],
                        primary_group,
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

    let final_dir = if omit_subdir {
        // Trailing `*` in category dir: publish files directly into target_base
        move_dir_contents(
            &publish_staging,
            &target_base,
            faults.force_cross_device_copy.load(Ordering::SeqCst),
        )?;
        let _ = std::fs::remove_dir_all(&publish_staging);
        target_base
    } else {
        let desired = target_base.join(nzbrush_core::nzb::sanitize_filename(&job.name));
        let dest_dir = unique_dir_path(&desired);
        publish_directory(
            &publish_staging,
            &dest_dir,
            faults.force_cross_device_copy.load(Ordering::SeqCst),
        )?;
        dest_dir
    };

    if faults.fail_after_publish_before_commit.load(Ordering::SeqCst) {
        // Record final_dir on job so caller can test crash between publish and DB commit
        job.final_dir = Some(final_dir);
        job.published = true;
        return Err(NzbError::Storage(
            "Injected fault: crash after publish before DB commit".into(),
        ));
    }

    let final_files = collect_files_recursive(&final_dir)?;
    stages.push(StageLogEntry {
        name: "Move".into(),
        actions: vec![format!(
            "Published {} file(s) to {}",
            final_files.len(),
            final_dir.display()
        )],
    });

    // Clean up temporary staging & work directory on success
    let _ = std::fs::remove_dir_all(&unpack_staging);
    let _ = std::fs::remove_dir_all(&job.work_dir);

    // Step 6: Post-Processing Script via `NZBRUSH_*` env vars
    let script_log = maybe_run_pp_script(
        cfg,
        job,
        &final_dir,
        0,
        true,
        &final_files,
        primary_group,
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
        if cfg.script_can_fail && sl.exit_code != 0 {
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
    match run_post_proc_script(
        cfg,
        sname,
        job,
        dir,
        pp_status,
        job_ok,
        final_files,
        primary_group,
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
fn publish_directory(src_dir: &Path, dest_dir: &Path, force_cross_fs: bool) -> Result<()> {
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
    copy_dir_recursive(src_dir, &tmp_dest)?;
    std::fs::rename(&tmp_dest, dest_dir)?;
    let _ = std::fs::remove_dir_all(src_dir);
    Ok(())
}

fn move_dir_contents(src_dir: &Path, dest_dir: &Path, force_cross_fs: bool) -> Result<()> {
    for src in collect_files_recursive(src_dir)? {
        let rel = src.strip_prefix(src_dir).unwrap_or(&src);
        let target = unique_file_path(&dest_dir.join(rel));
        if let Some(p) = target.parent() {
            std::fs::create_dir_all(p)?;
        }
        if !force_cross_fs && std::fs::rename(&src, &target).is_ok() {
            continue;
        }
        let tmp = target.with_extension("nzbrush_part");
        std::fs::copy(&src, &tmp)?;
        std::fs::rename(&tmp, &target)?;
        let _ = std::fs::remove_file(&src);
    }
    Ok(())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let sp = entry.path();
        let dp = dst.join(entry.file_name());
        if sp.is_dir() {
            copy_dir_recursive(&sp, &dp)?;
        } else {
            std::fs::copy(&sp, &dp)?;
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
    for entry in std::fs::read_dir(dir)? {
        let p = entry?.path();
        if !p.is_file() {
            continue;
        }
        let name = p
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        if name.starts_with("__nzbrush_") {
            continue;
        }
        out.push(p);
    }
    out.sort();
    Ok(out)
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
