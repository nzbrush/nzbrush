use super::super::archive_ops::{run_nested_par2_verify_and_repair, NestedPar2Outcome};
use super::super::du_reuse::{apply_nested_par2_mutations, DirectUnpackReusableSet};
use super::super::fs_ops::paths_refer_to_same_file;
use super::super::publish::fail_postproc_with_script;
use super::super::PostProcResult;
use super::extract::{
    extract_archive_with_rar_retry, record_direct_unpack_reuse_report, ExtractRetryScope,
    OuterUnpackFoldCtx,
};
use crate::fault::FaultInjector;
use crate::scripts::PostProcScriptContext;
use nzbrush_core::archive::{
    prescan_archive_par2_indices, ExtractOptions, ExtractReport, PasswordCandidate,
};
use nzbrush_core::config::Config;
use nzbrush_core::error::{NzbError, Result};
use nzbrush_core::par2::{NestedPar2Cache, Par2RepairReport, Par2VerifyReport};
use nzbrush_core::state::{JobRecord, StageLogEntry, StateStore};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

pub(super) async fn unpack_outer_archives_sequential(
    first_archives: &[PathBuf],
    work_files: &mut Vec<PathBuf>,
    ctx: &mut OuterUnpackFoldCtx<'_>,
) -> Result<Option<PostProcResult>> {
    let extract_opts = ExtractOptions {
        preserve_rar_mtime: !ctx.cfg.ignore_unrar_dates,
        flat: ctx.cfg.flat_unpack,
        keep_broken: ctx.cfg.keep_broken_archives,
    };
    for arch in first_archives {
        if let Some(finish) = extract_archive_with_rar_retry(
            arch,
            work_files,
            extract_opts,
            ctx,
            ExtractRetryScope::Outer {
                pending_reusable_sets: None,
            },
        )
        .await?
        {
            return Ok(Some(finish));
        }
    }
    Ok(None)
}

pub(super) async fn unpack_outer_archives_with_partial_reuse(
    first_archives: &[PathBuf],
    work_files: &mut Vec<PathBuf>,
    reusable_sets: &mut Vec<DirectUnpackReusableSet>,
    nested_par2_cache: &Arc<Mutex<NestedPar2Cache>>,
    used_direct_unpack: &mut bool,
    ctx: &mut OuterUnpackFoldCtx<'_>,
) -> Result<Option<PostProcResult>> {
    let extract_opts = ExtractOptions {
        preserve_rar_mtime: !ctx.cfg.ignore_unrar_dates,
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
            let action = if rs.renamed_volumes > 0 {
                format!(
                    "Direct Unpack reused for {arch_name}: {} file(s) (after {} zero-copy PAR2 rename(s))",
                    rep.extracted_files.len(),
                    rs.renamed_volumes
                )
            } else {
                format!(
                    "Direct Unpack reused for {arch_name}: {} file(s)",
                    rep.extracted_files.len()
                )
            };
            record_direct_unpack_reuse_report(
                &ctx.job.nzo_id,
                "partial_set_reused",
                Some(&arch_name),
                rs.renamed_volumes,
                &rep,
                rep.source_volumes.iter().cloned(),
                ctx.passwords,
                ctx.job.password.as_deref(),
                ctx.script_ctx,
                ctx.extracted_any,
                ctx.expected_extracted_files,
                ctx.archive_source_files,
                ctx.unpack_actions,
                action,
            );
            continue;
        }

        if let Some(finish) = extract_archive_with_rar_retry(
            arch,
            work_files,
            extract_opts,
            ctx,
            ExtractRetryScope::Outer {
                pending_reusable_sets: Some((reusable_sets, nested_par2_cache)),
            },
        )
        .await?
        {
            return Ok(Some(finish));
        }
    }
    Ok(None)
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn prescan_archives_into_nested_par2_cache(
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
    crate::postproc::priority::spawn_blocking(move || {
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
pub(super) async fn verify_and_repair_nested_par2_stage(
    cfg: &Config,
    store: &Arc<StateStore>,
    job: &mut JobRecord,
    primary_group: &str,
    faults: &FaultInjector,
    script_ctx: &PostProcScriptContext,
    unpack_staging: &Path,
    nested_par2_cache: &Arc<Mutex<NestedPar2Cache>>,
    processed_inner_par2_sets: &mut HashSet<(PathBuf, [u8; 16])>,
    expected_extracted_files: &mut Vec<PathBuf>,
    unpack_actions: &mut Vec<String>,
    par2_verify_reports: &mut Vec<Par2VerifyReport>,
    par2_repair_reports: &mut Vec<Par2RepairReport>,
    stages: &mut Vec<StageLogEntry>,
    partial_broken_reasons: &mut Vec<String>,
    partial_broken_pp_status: &mut i32,
    broken_output_files: &mut HashSet<PathBuf>,
    cancel: &Arc<AtomicBool>,
) -> Result<Option<PostProcResult>> {
    if !cfg.process_unpacked_par2 {
        return Ok(None);
    }
    match run_nested_par2_verify_and_repair(
        cfg,
        store,
        job,
        unpack_staging,
        nested_par2_cache,
        processed_inner_par2_sets,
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
            apply_nested_par2_mutations(expected_extracted_files, mutations);
            Ok(None)
        }
        Ok(NestedPar2Outcome::Failed(msg)) => {
            let _ = std::fs::remove_dir_all(unpack_staging);
            if !unpack_actions.is_empty() {
                stages.push(StageLogEntry {
                    name: "Unpack".into(),
                    actions: std::mem::take(unpack_actions),
                });
            }
            let stages_out = std::mem::take(stages);
            Ok(Some(
                fail_postproc_with_script(
                    cfg,
                    job,
                    1,
                    primary_group,
                    script_ctx,
                    faults,
                    msg,
                    stages_out,
                )
                .await,
            ))
        }
        Err(NzbError::Cancelled) => {
            let _ = std::fs::remove_dir_all(unpack_staging);
            Err(NzbError::Cancelled)
        }
        Err(e) => Err(e),
    }
}
