use super::archive_ops::{
    collect_rar_candidates, find_archive_entrypoints_for_job,
    find_archive_entrypoints_with_passwords, needs_pre_unpack_rar_recovery,
    record_extract_password_meta, run_extract_in_blocking, run_nested_par2_verify_and_repair,
    run_rar_recovery_in_dir, NestedPar2Outcome,
};
use super::du_reuse::{
    apply_nested_par2_mutations, evaluate_direct_unpack_reuse_for_job,
    try_prepare_target_fs_unpack_staging, DirectUnpackReuseDecision,
};
use super::fs_ops::{
    extract_braced_password_after_cat_prefix, insert_normalized_path, list_non_meta_files,
    path_matches_path_set, sanitize_error_paths_for_config, StagingDirGuard,
};
use super::par2_helpers::{append_repair_stage_actions, record_rar_repaired_paths};
use super::publish::{maybe_run_pp_script, persist_postproc_checkpoint};
use super::PostProcResult;
use crate::fault::FaultInjector;
use crate::scripts::PostProcScriptContext;
use nzbrush_core::archive::{
    detect_archive_format, parse_7z_volume_path, parse_rar_volume_name,
    resolve_password_candidates, ArchiveFormat, ExtractOptions, ExtractOutcome, ExtractReport,
    PasswordCandidate,
};
use nzbrush_core::config::{Config, EncryptedArchivePolicy, PostProcessLevel};
use nzbrush_core::error::{NzbError, Result};
use nzbrush_core::par2::{Par2RepairReport, Par2VerifyReport};
use nzbrush_core::sorting::collect_files_recursive;
use nzbrush_core::state::{JobRecord, JobStatus, StageLogEntry, StateStore};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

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
        if trimmed != raw
            && !trimmed.is_empty()
            && !already_higher(trimmed, candidates, &to_insert)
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

        // Reuse Direct Unpack results when no byte-level repair occurred (including pure zero-copy
        // PAR2 atomic renames where every archive volume is remapped and no new archive appeared).
        if let Some(du_rep) = direct_unpack_report {
            match evaluate_direct_unpack_reuse_for_job(
                &job.work_dir,
                &unpack_staging,
                &du_rep,
                par2_repair_reports,
                had_rar_repair,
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
                DirectUnpackReuseDecision::Fallback { reason } => {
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
            let mut first_archives =
                find_archive_entrypoints_for_job(&work_files, &passwords, Some(&job.name));

            // Pre-unpack RAR recovery when `.rev` volumes can reconstruct a missing first volume
            // or a `.rar` volume has a corrupted header signature repairable via embedded RR / `.rev`.
            if !*outer_rar_recovery_attempted
                && needs_pre_unpack_rar_recovery(&work_files, &first_archives)
            {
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
                if let Some(remote_unpack) = try_prepare_target_fs_unpack_staging(cfg, job, faults)
                {
                    remote_staging_guard.track(remote_unpack.clone());
                    unpack_staging = remote_unpack;
                    unpack_on_target_fs = true;
                }
                let pw_sources = summarize_password_sources(&passwords);
                tracing::info!(
                    component = "unpack",
                    nzo_id = %job.nzo_id,
                    sets = first_archives.len(),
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
                for arch in first_archives {
                    if cancel.load(Ordering::Relaxed) {
                        let _ = std::fs::remove_dir_all(&unpack_staging);
                        return Err(NzbError::Cancelled);
                    }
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
                        &work_files,
                        &unpack_staging,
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

                    // On RAR corruption or partial extraction, attempt RAR Recovery Record / `.rev` repair once
                    // before failing or settling for partial output.
                    if is_rar
                        && !*outer_rar_recovery_attempted
                        && matches!(
                            outcome,
                            ExtractOutcome::Corrupt(_) | ExtractOutcome::PartialCorrupt { .. }
                        )
                    {
                        *outer_rar_recovery_attempted = true;
                        let rar_cands = collect_rar_candidates(&work_files);
                        tracing::info!(
                            component = "unpack",
                            nzo_id = %job.nzo_id,
                            trigger = "corrupt_extract_retry",
                            archive = %arch_name,
                            rar_candidates = rar_cands.len(),
                            "Attempting RAR .rev/RR recovery after corrupt extraction"
                        );
                        if job.status != JobStatus::Repairing {
                            job.status = JobStatus::Repairing;
                            let _ = store.update_job_progress(job);
                        }
                        let rrep =
                            match run_rar_recovery_in_dir(&job.work_dir, rar_cands, cancel).await {
                                Ok(r) => r,
                                Err(NzbError::Cancelled) => {
                                    let _ = std::fs::remove_dir_all(&unpack_staging);
                                    return Err(NzbError::Cancelled);
                                }
                                Err(e) => return Err(e),
                            };
                        if job.status != JobStatus::Unpacking {
                            job.status = JobStatus::Unpacking;
                            let _ = store.update_job_progress(job);
                        }
                        if rrep.did_repair() {
                            record_rar_repaired_paths(&job.work_dir, &rrep, rar_repaired_paths);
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
                            append_repair_stage_actions(stages, sanitized);
                            work_files = list_non_meta_files(&job.work_dir)?;
                            outcome = match run_extract_in_blocking(
                                &arch,
                                &work_files,
                                &unpack_staging,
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
                                        "Extracted file disappeared during unpack: {}",
                                        ef.file_name()
                                            .map(|s| s.to_string_lossy().into_owned())
                                            .unwrap_or_else(|| "unknown".into())
                                    )));
                                }
                            }
                            extracted_any = true;
                            expected_extracted_files.extend(rep.extracted_files.iter().cloned());
                            record_extract_password_meta(
                                &rep,
                                &passwords,
                                job.password.as_deref(),
                                script_ctx,
                            );
                            for src in &rep.source_volumes {
                                archive_source_files.insert(src.clone());
                            }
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
                            extracted_any = true;
                            expected_extracted_files.extend(report.extracted_files.iter().cloned());
                            record_extract_password_meta(
                                &report,
                                &passwords,
                                job.password.as_deref(),
                                script_ctx,
                            );
                            for src in &report.source_volumes {
                                archive_source_files.insert(src.clone());
                            }
                            for cf in &report.corrupt_files {
                                broken_output_files.insert(cf.clone());
                            }
                            let clean_reason = sanitize_error_paths_for_config(&reason, cfg);
                            tracing::warn!(
                                component = "unpack",
                                nzo_id = %job.nzo_id,
                                format = archive_format_label(Some(report.format)),
                                archive = %arch_name,
                                error = %clean_reason,
                                encrypted_policy = ?cfg.pause_on_pwrar,
                                keep_broken_archives = cfg.keep_broken_archives,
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
                        ExtractOutcome::WrongPassword { .. } => {
                            let _ = std::fs::remove_dir_all(&unpack_staging);
                            script_ctx.encrypted = true;
                            tracing::warn!(
                                component = "unpack",
                                nzo_id = %job.nzo_id,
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
                                "Archive extraction failed: password required or rejected"
                            );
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
                                EncryptedArchivePolicy::Pause => {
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
                            let msg = sanitize_error_paths_for_config(
                                &format!("Unpack failed: {err}"),
                                cfg,
                            );
                            tracing::error!(
                                component = "unpack",
                                nzo_id = %job.nzo_id,
                                format = arch_fmt_label,
                                archive = %arch_name,
                                error = %msg,
                                encrypted_policy = ?cfg.pause_on_pwrar,
                                keep_broken_archives = cfg.keep_broken_archives,
                                retained_files = 0usize,
                                broken_files = 0usize,
                                elapsed_ms = extract_elapsed_ms,
                                "Archive extraction failed"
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
                            for src in &rep.source_volumes {
                                let _ = std::fs::remove_file(src);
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
                            for src in &report.source_volumes {
                                let _ = std::fs::remove_file(src);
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
