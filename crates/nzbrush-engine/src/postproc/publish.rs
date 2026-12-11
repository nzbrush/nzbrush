use super::archive_ops::{has_explicit_archive_or_volume_ext, infer_preserved_package_extension};
use super::fs_ops::{
    self, append_broken_suffix, collect_intact_prefix_paths, list_non_meta_files,
    move_dir_contents, normalize_lexical_path, paths_overlap, publish_directory,
    resolve_job_target_dir, sanitize_error_paths_for_config, stage_file_for_publish,
    stage_file_hardlink_or_copy, unique_dir_path, unique_file_path, PathMatchIndex,
    StagingDirGuard,
};
use super::par2_helpers::format_capped_list;
use super::PostProcResult;
use crate::fault::FaultInjector;
use crate::scripts::{run_post_proc_script, PostProcScriptContext};
use nzbrush_core::config::{Config, PostProcessLevel, UnwantedExtAction};
use nzbrush_core::error::{NzbError, Result};
use nzbrush_core::par2::{compute_file_prefix_16k_md5, Par2RepairReport, Par2VerifyReport};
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
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

fn is_sample_like_path(path: &Path) -> bool {
    let lower = path
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let in_sample_dir = path.components().any(|c| {
        c.as_os_str()
            .to_string_lossy()
            .eq_ignore_ascii_case("sample")
    });
    in_sample_dir
        || lower.contains("sample.")
        || lower.ends_with("-sample.mkv")
        || lower.ends_with(".sample")
}

fn is_in_macosx_tree(root: &Path, path: &Path) -> bool {
    let rel = path.strip_prefix(root).unwrap_or(path);
    rel.parent().is_some_and(|parent| {
        parent.components().any(|c| match c {
            std::path::Component::Normal(s) => s.to_string_lossy().eq_ignore_ascii_case("__macosx"),
            _ => false,
        })
    })
}

fn is_confirmed_appledouble_file(path: &Path) -> bool {
    use std::io::Read;

    let is_dot_underscore = path
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|leaf| leaf.starts_with("._"));
    if !is_dot_underscore {
        return false;
    }
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    let mut hdr = [0u8; 4];
    f.read_exact(&mut hdr).is_ok() && hdr == [0x00, 0x05, 0x16, 0x07]
}

fn is_unpack_staging_appledouble_junk(unpack_staging: &Path, path: &Path) -> bool {
    is_in_macosx_tree(unpack_staging, path) || is_confirmed_appledouble_file(path)
}

pub(super) fn resolve_safe_publish_staging_dest(
    publish_staging: &Path,
    rel_out: &Path,
) -> Result<PathBuf> {
    use std::path::Component;

    if rel_out.as_os_str().is_empty() || rel_out.is_absolute() {
        return Err(NzbError::SecurityBoundary(format!(
            "Refusing to stage invalid output path: {}",
            rel_out.display()
        )));
    }
    let mut has_normal = false;
    for comp in rel_out.components() {
        match comp {
            Component::Normal(_) => has_normal = true,
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(NzbError::SecurityBoundary(format!(
                    "Refusing to stage output path escaping publish staging: {}",
                    rel_out.display()
                )));
            }
        }
    }
    if !has_normal {
        return Err(NzbError::SecurityBoundary(format!(
            "Refusing to stage empty output path: {}",
            rel_out.display()
        )));
    }

    let joined = publish_staging.join(rel_out);
    let dest = unique_file_path(&joined);
    let norm_root = normalize_lexical_path(publish_staging);
    let norm_dest = normalize_lexical_path(&dest);
    let strictly_inside = norm_dest.strip_prefix(&norm_root).ok().is_some_and(|rel| {
        !rel.as_os_str().is_empty()
            && !rel.components().any(|c| {
                matches!(
                    c,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )
            })
    });
    if !strictly_inside {
        return Err(NzbError::SecurityBoundary(format!(
            "Refusing to stage output outside publish staging: {}",
            rel_out.display()
        )));
    }
    Ok(dest)
}

fn normalize_preserved_package_plan(
    src: &Path,
    job_name: &str,
    plan: &mut nzbrush_core::sorting::SortPlan,
) {
    let Some(pkg_ext) = infer_preserved_package_extension(src, Some(job_name)) else {
        return;
    };
    let Some(file_name) = plan
        .relative_output_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
    else {
        return;
    };
    let expected_suffix = format!(".{pkg_ext}");
    let ends_with_pkg_ext = |name: &str| {
        name.get(name.len().saturating_sub(expected_suffix.len())..)
            .is_some_and(|tail| tail.eq_ignore_ascii_case(&expected_suffix))
    };
    if ends_with_pkg_ext(&file_name) {
        return;
    }
    if src.extension().is_none() {
        plan.relative_output_path
            .set_file_name(format!("{file_name}.{pkg_ext}"));
        plan.recovered_extension = Some(pkg_ext.to_string());
        return;
    }
    if plan.deobfuscated {
        if let Some((before_last_ext, _)) = file_name.rsplit_once('.') {
            if ends_with_pkg_ext(before_last_ext) {
                plan.relative_output_path.set_file_name(before_last_ext);
            } else {
                plan.relative_output_path
                    .set_file_name(format!("{before_last_ext}.{pkg_ext}"));
            }
            plan.recovered_extension = Some(pkg_ext.to_string());
        }
    }
}

fn first_non_empty_line_capped(text: &str, max_chars: usize) -> String {
    let line = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("");
    let mut out: String = line.chars().take(max_chars).collect();
    if line.chars().count() > max_chars {
        out.push_str("...");
    }
    out
}

fn try_prepare_target_fs_publish_staging(cfg: &Config, job: &JobRecord) -> Option<PathBuf> {
    let (target_base, _omit_subdir) = resolve_job_target_dir(cfg, &job.category);
    if assert_within_allowed_roots(&target_base, &cfg.effective_root_dirs()).is_err() {
        return None;
    }
    if paths_overlap(&job.work_dir, &target_base) {
        return None;
    }
    let remote_publish = target_base.join(format!(
        ".nzbrush_publish_{}",
        nzbrush_core::nzb::sanitize_filename(&job.nzo_id)
    ));
    if remote_publish.exists() {
        if let Err(e) = std::fs::remove_dir_all(&remote_publish) {
            tracing::warn!(
                component = "postproc",
                nzo_id = %job.nzo_id,
                error = %sanitize_error_paths_for_config(&e.to_string(), cfg),
                "Failed to remove stale target-FS publish staging dir; falling back to local staging"
            );
            return None;
        }
    }
    if let Err(e) = std::fs::create_dir_all(&remote_publish) {
        tracing::warn!(
            component = "postproc",
            nzo_id = %job.nzo_id,
            error = %sanitize_error_paths_for_config(&e.to_string(), cfg),
            "Failed to create target-FS publish staging dir; falling back to local staging"
        );
        return None;
    }
    Some(remote_publish)
}

/// Persist a durable post-processing checkpoint recording the actual on-disk files in
/// `work_dir` alongside their lengths and leading-16 KiB MD5 digests.
pub(super) async fn persist_postproc_checkpoint(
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
    let span = tracing::Span::current();
    let built = tokio::task::spawn_blocking(move || {
        let _enter = span.enter();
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
        if store.save_postproc_checkpoint(nzo_id, &cp).is_ok() {
            tracing::debug!(
                component = "postproc",
                nzo_id = %nzo_id,
                stage = %cp.stage,
                verified_ok = cp.verified_ok,
                files = cp.files.len(),
                "Saved post-processing checkpoint"
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn maybe_run_pp_script(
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
    let script_start = Instant::now();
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
        Ok(res) => {
            let elapsed_ms = script_start.elapsed().as_millis() as u64;
            if res.log_record.exit_code == 0 {
                tracing::info!(
                    component = "postproc",
                    nzo_id = %job.nzo_id,
                    script = %sname,
                    exit_code = res.log_record.exit_code,
                    elapsed_ms,
                    script_can_fail = cfg.script_can_fail,
                    "Post-processing script completed"
                );
            } else {
                let first_line = first_non_empty_line_capped(&res.log_record.output, 200);
                tracing::warn!(
                    component = "postproc",
                    nzo_id = %job.nzo_id,
                    script = %sname,
                    exit_code = res.log_record.exit_code,
                    elapsed_ms,
                    script_can_fail = cfg.script_can_fail,
                    first_error_line = %first_line,
                    "Post-processing script exited with non-zero status"
                );
            }
            Some(res.log_record)
        }
        Err(e) => {
            let elapsed_ms = script_start.elapsed().as_millis() as u64;
            let err_str = format!("Failed to run script: {e}");
            let first_line = first_non_empty_line_capped(&err_str, 200);
            tracing::warn!(
                component = "postproc",
                nzo_id = %job.nzo_id,
                script = %sname,
                exit_code = -1i32,
                elapsed_ms,
                script_can_fail = cfg.script_can_fail,
                first_error_line = %first_line,
                "Post-processing script execution failed"
            );
            Some(ScriptLogRecord {
                id: 0,
                nzo_id: job.nzo_id.clone(),
                script_name: sname.to_string(),
                stage: "postproc".into(),
                exit_code: -1,
                output: err_str,
                started_at: jiff::Timestamp::now().as_second(),
                finished_at: jiff::Timestamp::now().as_second(),
            })
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn stage_and_publish_output(
    cfg: &Config,
    store: &Arc<StateStore>,
    job: &mut JobRecord,
    verifying_baseline: Option<&JobRecord>,
    primary_group: &str,
    faults: &FaultInjector,
    cancel: Arc<AtomicBool>,
    unpack_staging: PathBuf,
    unpack_on_target_fs: bool,
    mut remote_staging_guard: StagingDirGuard,
    used_direct_unpack: bool,
    extracted_any: bool,
    expected_extracted_files: Vec<PathBuf>,
    archive_source_files: HashSet<PathBuf>,
    claimed_protected_paths: HashSet<PathBuf>,
    broken_output_files: HashSet<PathBuf>,
    verified_ok: bool,
    partial_broken_reasons: Vec<String>,
    partial_broken_pp_status: i32,
    par2_verify_reports: Vec<Par2VerifyReport>,
    par2_repair_reports: Vec<Par2RepairReport>,
    mut stages: Vec<StageLogEntry>,
    mut script_ctx: PostProcScriptContext,
) -> Result<PostProcResult> {
    super::sync_live_user_edits_with_baseline(store, job, verifying_baseline);

    // Step 3: Assemble staging output directory (respecting Level 2 keep archives vs Level 3 delete archives/par2)
    let local_publish_staging = job.work_dir.join(format!("_PUBLISH_{}", job.nzo_id));
    if local_publish_staging.exists() {
        let _ = std::fs::remove_dir_all(&local_publish_staging);
    }
    let mut publish_on_target_fs = false;
    let publish_staging = if unpack_on_target_fs && extracted_any {
        if let Some(remote_publish) = try_prepare_target_fs_publish_staging(cfg, job) {
            remote_staging_guard.track(remote_publish.clone());
            publish_on_target_fs = true;
            remote_publish
        } else {
            std::fs::create_dir_all(&local_publish_staging)?;
            local_publish_staging
        }
    } else {
        std::fs::create_dir_all(&local_publish_staging)?;
        local_publish_staging
    };

    // Gather files to publish alongside their source root so relative subdirectory structure
    // is preserved whenever `flat_unpack == false`.
    let mut candidate_files: Vec<(PathBuf, PathBuf)> = Vec::new();
    if extracted_any {
        if !unpack_staging.is_dir() {
            return Err(NzbError::Storage(
                "Unpack staging directory disappeared before publish".into(),
            ));
        }
        for ef in &expected_extracted_files {
            if job.pp_level.as_i32() >= PostProcessLevel::Unpack.as_i32() && is_rar_rev_file(ef) {
                continue;
            }
            if is_unpack_staging_appledouble_junk(&unpack_staging, ef) {
                continue;
            }
            if !ef.is_file() {
                return Err(NzbError::Storage(format!(
                    "Extracted file disappeared from unpack staging before publish: {}",
                    ef.file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "unknown".into())
                )));
            }
        }
        for f in collect_files_recursive(&unpack_staging)? {
            if job.pp_level.as_i32() >= PostProcessLevel::Unpack.as_i32() && is_rar_rev_file(&f) {
                continue;
            }
            if is_unpack_staging_appledouble_junk(&unpack_staging, &f) {
                continue;
            }
            candidate_files.push((unpack_staging.clone(), f));
        }
    }

    let intact_downloaded_paths =
        collect_intact_prefix_paths(store, &job.nzo_id, &job.work_dir, true);
    let archive_source_index = PathMatchIndex::from_set(&archive_source_files);
    let work_files = list_non_meta_files(&job.work_dir)?;
    for f in work_files {
        let is_par2 = !claimed_protected_paths.contains(&f)
            && if intact_downloaded_paths.contains(&f) {
                fs_ops::is_primary_par2_file_path(&f)
            } else {
                fs_ops::is_par2_file_path(&f)
            };
        let is_rev = is_rar_rev_file(&f);
        let is_archive = archive_source_index.contains(&f);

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
    let mut deobf_renames: Vec<String> = Vec::new();
    for (root_dir, src) in candidate_files {
        if !src.is_file() {
            return Err(NzbError::Storage(format!(
                "Staged candidate file disappeared before publish: {}",
                src.file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "unknown".into())
            )));
        }
        let fsize = std::fs::metadata(&src).map(|m| m.len()).unwrap_or(0);
        let allow_deobf = deobf_target.as_deref() == Some(src.as_path());
        let mut plan = plan_file_sort_in_root(
            &job.name,
            &job.category,
            Some(&root_dir),
            &src,
            fsize,
            skip_deobfuscate,
            Some(allow_deobf),
            cfg,
        );
        if !extracted_any && !has_explicit_archive_or_volume_ext(&src) {
            normalize_preserved_package_plan(&src, &job.name, &mut plan);
        }
        if plan.deobfuscated || plan.recovered_extension.is_some() || plan.matched_rule.is_some() {
            let old_name = src
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| src.display().to_string());
            let new_rel = plan.relative_output_path.to_string_lossy();
            deobf_renames.push(format!(
                "{old_name}->{new_rel}(deobf={},ext_rec={},rule={})",
                plan.deobfuscated,
                plan.recovered_extension.as_deref().unwrap_or("none"),
                plan.matched_rule.as_deref().unwrap_or("none")
            ));
        }
        let rel_out = if broken_output_files.contains(&src) {
            append_broken_suffix(&plan.relative_output_path)
        } else {
            plan.relative_output_path
        };
        let dest = resolve_safe_publish_staging_dest(&publish_staging, &rel_out)?;
        if let Some(p) = dest.parent() {
            std::fs::create_dir_all(p)?;
        }
        if unpack_on_target_fs && publish_on_target_fs && src.starts_with(&unpack_staging) {
            stage_file_for_publish(&src, &dest, true)?;
        } else {
            stage_file_hardlink_or_copy(&src, &dest)?;
        }
        staged_files.push(dest);
    }
    if !deobf_renames.is_empty() {
        tracing::info!(
            component = "postproc",
            nzo_id = %job.nzo_id,
            count = deobf_renames.len(),
            renames = %format_capped_list(&deobf_renames, 15),
            "Applied deobfuscation/sorting renames"
        );
    }

    // Step 4: Cleanup & Unwanted Extensions Check on Final Files
    let cleanup = run_cleanup_and_checks(&publish_staging, cfg)?;
    let expected_after_cleanup = staged_files
        .len()
        .saturating_sub(cleanup.removed_files.len());
    if cleanup.retained_files.len() + cleanup.errors.len() < expected_after_cleanup {
        let _ = std::fs::remove_dir_all(&publish_staging);
        return Err(NzbError::Storage(format!(
            "Publish staging lost file(s) before cleanup ({} retained vs {} expected)",
            cleanup.retained_files.len(),
            expected_after_cleanup
        )));
    }
    let samples_removed = cleanup
        .removed_files
        .iter()
        .filter(|p| is_sample_like_path(p))
        .count();
    if !cleanup.removed_files.is_empty() || !cleanup.errors.is_empty() {
        tracing::info!(
            component = "postproc",
            nzo_id = %job.nzo_id,
            deleted = cleanup.removed_files.len(),
            samples_removed,
            retained = cleanup.retained_files.len(),
            errors = cleanup.errors.len(),
            "Cleanup and sample filtering completed"
        );
        if !cleanup.errors.is_empty() {
            tracing::warn!(
                component = "postproc",
                nzo_id = %job.nzo_id,
                errors = %format_capped_list(&cleanup.errors, 10),
                "Cleanup reported errors"
            );
        }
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
        let action = match cfg.unwanted_extensions_mode {
            UnwantedExtAction::Pause => "pause",
            UnwantedExtAction::Fail => "fail",
            UnwantedExtAction::Off => "off",
        };
        tracing::warn!(
            component = "postproc",
            nzo_id = %job.nzo_id,
            action,
            count = names.len(),
            files = %format_capped_list(&names, 15),
            "Unwanted extensions detected in staged files"
        );
        let msg = format!(
            "Unwanted extension detected in final files: {}",
            names.join(", ")
        );
        match cfg.unwanted_extensions_mode {
            UnwantedExtAction::Pause => {
                let _ = std::fs::remove_dir_all(&publish_staging);
                if unpack_on_target_fs {
                    let _ = std::fs::remove_dir_all(&unpack_staging);
                }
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
                if unpack_on_target_fs {
                    let _ = std::fs::remove_dir_all(&unpack_staging);
                }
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
        let _ = store.update_job_progress(job);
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
    let expected_publish_count = cleanup.retained_files.len();
    let publish_start = Instant::now();
    let span = tracing::Span::current();

    let publish_res = tokio::task::spawn_blocking(move || {
        let _enter = span.enter();
        let mut remote_staging_guard = remote_staging_guard;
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
                remote_staging_guard.disarm(&staging_c);
            }
            r.map(Some)
        } else {
            let r = publish_directory(&staging_c, &dest_c, force_cross, &cancel_pub);
            if r.is_ok() {
                remote_staging_guard.disarm(&staging_c);
            }
            r.map(|()| None)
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
        if final_files.len() < expected_publish_count {
            if omit_subdir {
                for f in &final_files {
                    let _ = std::fs::remove_file(f);
                }
            } else {
                let _ = std::fs::remove_dir_all(&dest_c);
            }
            return Err(NzbError::Storage(format!(
                "Published file count ({}) fell short of staged files ({}); aborting before source cleanup",
                final_files.len(),
                expected_publish_count
            )));
        }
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
        store_pub.update_job_progress(&job_snap)?;

        // Clean up temporary staging & work directory only AFTER `published = true` is durable.
        let _ = std::fs::remove_dir_all(&unpack_c);
        remote_staging_guard.disarm(&unpack_c);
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
    tracing::info!(
        component = "postproc",
        nzo_id = %job.nzo_id,
        storage = %final_dir.display(),
        category = %job.category,
        category_dir = %target_base.display(),
        flat_unpack = cfg.flat_unpack,
        single_file = final_files.len() == 1,
        files = final_files.len(),
        omit_subdir,
        partial = partial_reason.is_some(),
        publish_staging_mode = if publish_on_target_fs {
            "target_fs"
        } else {
            "local"
        },
        elapsed_ms = publish_start.elapsed().as_millis() as u64,
        "Published job output"
    );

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
