mod join;
mod multipart;
use super::archive_ops::{has_explicit_archive_or_volume_ext, infer_preserved_package_extension};
use super::fs_ops::{
    self, append_broken_suffix, list_non_meta_files, normalize_lexical_path,
    paths_on_different_filesystems, paths_overlap, prepare_direct_unpack_dir_for_rename,
    publish_directory_unique, resolve_job_target_dir, restore_work_dir_stash,
    sanitize_error_paths_for_config, stage_ephemeral_unpack_file, stage_file_hardlink_or_copy,
    stash_unretained_work_dir_entries, unique_dir_path, unique_file_path, PathMatchIndex,
    StagingDirGuard,
};
use super::par2_helpers::format_capped_list;
use super::snapshot::JobFileSnapshot;
use super::{PostProcPerfSnapshot, PostProcResult};
use crate::fault::FaultInjector;
use crate::scripts::{run_post_proc_script, PostProcScriptContext};
use nzbrush_core::config::{Config, PostProcessLevel, PublishConflict, UnwantedExtAction};
use nzbrush_core::error::{NzbError, Result};
use nzbrush_core::par2::{compute_file_prefix_16k_md5, Par2RepairReport, Par2VerifyReport};
use nzbrush_core::rar_recovery::is_rar_rev_file;
use nzbrush_core::sorting::{
    assert_within_allowed_roots, collect_files_recursive, contains_disc_structure,
    plan_file_sort_in_root, run_cleanup_and_checks, select_deobfuscation_target,
    unwrap_single_wrapper_dir, CleanupReport,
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

fn validate_safe_publish_rel_path(publish_staging: &Path, rel_out: &Path) -> Result<()> {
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
    let norm_root = normalize_lexical_path(publish_staging);
    let norm_dest = normalize_lexical_path(&joined);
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
    Ok(())
}

pub(super) fn resolve_safe_publish_staging_dest(
    publish_staging: &Path,
    rel_out: &Path,
) -> Result<PathBuf> {
    use std::path::Component;

    validate_safe_publish_rel_path(publish_staging, rel_out)?;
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

#[derive(Default)]
struct UnpackStagingScan {
    files: Vec<PathBuf>,
    subdirs: Vec<PathBuf>,
    has_non_regular_entries: bool,
}

fn scan_unpack_staging_tree(unpack_staging: &Path) -> Result<UnpackStagingScan> {
    let mut scan = UnpackStagingScan::default();
    if !unpack_staging.exists() {
        return Ok(scan);
    }
    let mut stack = vec![unpack_staging.to_path_buf()];
    while let Some(cur) = stack.pop() {
        for entry in std::fs::read_dir(&cur)? {
            let entry = entry?;
            let path = entry.path();
            let ft = entry.file_type()?;
            if ft.is_symlink() {
                scan.has_non_regular_entries = true;
                scan.files.push(path);
            } else if ft.is_dir() {
                scan.subdirs.push(path.clone());
                stack.push(path);
            } else if ft.is_file() {
                scan.files.push(path);
            } else {
                scan.has_non_regular_entries = true;
                scan.files.push(path);
            }
        }
    }
    scan.files.sort();
    Ok(scan)
}

enum CompiledCleanupPattern {
    RelPath {
        exact: String,
        glob: Option<globset::GlobMatcher>,
    },
    FilenameGlob(Option<globset::GlobMatcher>),
    ExactOrExt {
        raw: String,
        no_dot: String,
        has_dot: bool,
        starts_with_dot: bool,
    },
}

impl CompiledCleanupPattern {
    fn compile_list(patterns: &[String]) -> Vec<Self> {
        let mut out = Vec::with_capacity(patterns.len());
        for raw in patterns {
            let p = raw.trim().to_ascii_lowercase();
            if p.is_empty() {
                continue;
            }
            if p.contains('/') {
                let glob = globset::Glob::new(&p).ok().map(|g| g.compile_matcher());
                out.push(Self::RelPath { exact: p, glob });
                continue;
            }
            if p.contains('*') || p.contains('?') {
                let glob = globset::Glob::new(&p).ok().map(|g| g.compile_matcher());
                out.push(Self::FilenameGlob(glob));
                continue;
            }
            let starts_with_dot = p.starts_with('.');
            let has_dot = p.contains('.');
            let no_dot = p.trim_start_matches('.').to_string();
            out.push(Self::ExactOrExt {
                raw: p,
                no_dot,
                has_dot,
                starts_with_dot,
            });
        }
        out
    }

    fn matches(&self, rel_l: &str, fname_l: &str, ext_l: &str) -> bool {
        match self {
            Self::RelPath { exact, glob } => {
                glob.as_ref().is_some_and(|g| g.is_match(rel_l)) || rel_l == exact
            }
            Self::FilenameGlob(glob) => glob.as_ref().is_some_and(|g| g.is_match(fname_l)),
            Self::ExactOrExt {
                raw,
                no_dot,
                has_dot,
                starts_with_dot,
            } => {
                fname_l == raw
                    || (!ext_l.is_empty() && ext_l == no_dot && !has_dot)
                    || (!ext_l.is_empty() && *starts_with_dot && ext_l == no_dot)
            }
        }
    }
}

struct PlannedPublishFile {
    root_dir: PathBuf,
    src: PathBuf,
    rel_out: PathBuf,
    from_unpack_staging: bool,
}

/// Evaluate `run_cleanup_and_checks` rules against planned `work_dir` candidates without mutating
/// `work_dir` yet, returning `(CleanupReport, retained_relative_paths)`.
pub(super) fn evaluate_cleanup_plan_non_mutating(
    virtual_staging_root: &Path,
    candidates: &[(PathBuf, PathBuf)],
    cfg: &Config,
) -> Result<(CleanupReport, Vec<PathBuf>)> {
    let allowed = cfg.effective_root_dirs();
    assert_within_allowed_roots(virtual_staging_root, &allowed)?;

    let mut items: Vec<(PathBuf, PathBuf, PathBuf)> = candidates
        .iter()
        .map(|(src, rel)| (src.clone(), rel.clone(), virtual_staging_root.join(rel)))
        .collect();
    items.sort_by(|a, b| a.2.cmp(&b.2));

    let mut existing_items: Vec<(PathBuf, PathBuf, PathBuf)> = Vec::with_capacity(items.len());
    for (src, rel, vpath) in items {
        if std::fs::symlink_metadata(&src).is_ok() {
            existing_items.push((src, rel, vpath));
        }
    }

    let non_sample_count = existing_items
        .iter()
        .filter(|(_, _, vpath)| !is_sample_like_path(vpath))
        .count();
    let extensions = nzbrush_core::policy::extensions::ExtensionPolicy::new(cfg)?;
    let compiled_patterns = CompiledCleanupPattern::compile_list(&cfg.cleanup_list);

    let mut report = CleanupReport::default();
    let mut retained_rels = Vec::with_capacity(existing_items.len());

    for (src, rel_out, vpath) in existing_items {
        if src.is_symlink() && assert_within_allowed_roots(&src, &allowed).is_err() {
            report.errors.push(format!(
                "Skipped symlink escaping root boundary: {}",
                vpath.display()
            ));
            continue;
        }

        let rel_l = rel_out
            .to_string_lossy()
            .replace('\\', "/")
            .to_ascii_lowercase();
        let fname_l = rel_out
            .file_name()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        let ext_l = rel_out
            .extension()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();

        if extensions.blocks(&ext_l) {
            report.unwanted_matches.push(vpath.clone());
        }

        let remove_sample = is_sample_like_path(&vpath)
            && (cfg.ignore_samples == 2 || (cfg.ignore_samples == 1 && non_sample_count > 0));
        let matches_cleanup = compiled_patterns
            .iter()
            .any(|pat| pat.matches(&rel_l, &fname_l, &ext_l));

        if remove_sample || matches_cleanup {
            assert_within_allowed_roots(&src, &allowed)?;
            report.removed_files.push(vpath);
        } else {
            report.retained_files.push(vpath);
            retained_rels.push(rel_out);
        }
    }

    Ok((report, retained_rels))
}

#[allow(clippy::too_many_arguments)]
fn stage_retained_from_work_dir_and_publish(
    work_dir: &Path,
    staging_dir: &Path,
    desired_dest_dir: &Path,
    nzo_id: &str,
    retained_rel_paths: &[PathBuf],
    force_cross_fs: bool,
    cancel: &AtomicBool,
    publish_lock: Option<&parking_lot::Mutex<()>>,
) -> Result<(PathBuf, Option<Vec<PathBuf>>)> {
    if cancel.load(Ordering::Acquire) {
        return Err(NzbError::Cancelled);
    }
    if staging_dir.exists() {
        let _ = std::fs::remove_dir_all(staging_dir);
    }
    std::fs::create_dir_all(staging_dir)?;

    let mut created_dirs: HashSet<PathBuf> =
        HashSet::with_capacity(retained_rel_paths.len().min(32) + 2);
    created_dirs.insert(staging_dir.to_path_buf());

    for rel in retained_rel_paths {
        if cancel.load(Ordering::Acquire) {
            let _ = std::fs::remove_dir_all(staging_dir);
            return Err(NzbError::Cancelled);
        }
        let src = work_dir.join(rel);
        let dst = staging_dir.join(rel);
        if let Some(parent) = dst.parent() {
            if !created_dirs.contains(parent) {
                if let Err(err) = std::fs::create_dir_all(parent) {
                    let _ = std::fs::remove_dir_all(staging_dir);
                    return Err(err.into());
                }
                created_dirs.insert(parent.to_path_buf());
            }
        }
        if let Err(err) = stage_file_hardlink_or_copy(&src, &dst) {
            let _ = std::fs::remove_dir_all(staging_dir);
            return Err(err.into());
        }
    }

    let res = publish_directory_unique(
        staging_dir,
        desired_dest_dir,
        nzo_id,
        force_cross_fs,
        cancel,
        publish_lock,
    );
    if res.is_err() {
        let _ = std::fs::remove_dir_all(staging_dir);
    }
    res.map(|dest| (dest, None))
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
    let built = crate::postproc::priority::spawn_blocking(move || {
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
    // Preserve the exact job-selected script name (including commas). Only
    // administrator-configured lists expand into multiple executables.
    let hooks = if job_ok {
        &cfg.postproc_success_scripts
    } else {
        &cfg.postproc_failure_scripts
    };
    let mut names = Vec::new();
    for name in std::iter::once(&job.script).chain(hooks) {
        let name = name.trim();
        if !name.is_empty()
            && !name.eq_ignore_ascii_case("none")
            && !name.eq_ignore_ascii_case("default")
            && !names.contains(&name)
        {
            names.push(name);
        }
    }
    if names.is_empty() {
        return None;
    }
    // The publication worker has no Tokio task-local meter. Switch here so
    // success and failure hooks both start a fresh elapsed clock, but a
    // skipped or unconfigured script never appears as a live stage.
    crate::postproc::priority::stage(JobStatus::RunningScript);
    let _hold = crate::postproc::hold_downloads(cfg.pause_on_script);
    let mut log: Option<ScriptLogRecord> = None;
    let mut context = ctx.clone();
    for sname in names {
        let entry = run_pp_hook(
            cfg,
            job,
            dir,
            pp_status,
            job_ok,
            final_files,
            primary_group,
            &context,
            faults,
            sname,
        )
        .await;
        let failed = entry.exit_code != 0;
        context.previous_status = Some(if failed || context.previous_status == Some("FAILURE") {
            "FAILURE"
        } else {
            "SUCCESS"
        });
        if let Some(ref mut previous) = log {
            previous.script_name.push_str(" -> ");
            previous.script_name.push_str(sname);
            previous
                .output
                .push_str(&format!("\n[{sname}: {}]\n", entry.exit_code));
            previous.output.push_str(&entry.output);
            previous.finished_at = entry.finished_at;
            if previous.exit_code == 0 {
                previous.exit_code = entry.exit_code;
            }
        } else {
            log = Some(entry);
        }
        if failed && cfg.script_can_fail {
            break;
        }
    }
    log
}
#[allow(clippy::too_many_arguments)]
async fn run_pp_hook(
    cfg: &Config,
    job: &JobRecord,
    dir: &Path,
    pp_status: i32,
    job_ok: bool,
    final_files: &[PathBuf],
    primary_group: &str,
    ctx: &PostProcScriptContext,
    faults: &FaultInjector,
    sname: &str,
) -> ScriptLogRecord {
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
            res.log_record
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
            ScriptLogRecord {
                id: 0,
                nzo_id: job.nzo_id.clone(),
                script_name: sname.to_string(),
                stage: "postproc".into(),
                exit_code: -1,
                output: err_str,
                started_at: jiff::Timestamp::now().as_second(),
                finished_at: jiff::Timestamp::now().as_second(),
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn fail_postproc_with_script(
    cfg: &Config,
    job: &mut JobRecord,
    pp_status: i32,
    primary_group: &str,
    ctx: &PostProcScriptContext,
    faults: &FaultInjector,
    reason: String,
    stages: Vec<StageLogEntry>,
) -> PostProcResult {
    let work_dir = job.work_dir.clone();
    job.fail_message = reason.clone();
    let script_log = maybe_run_pp_script(
        cfg,
        job,
        &work_dir,
        pp_status,
        false,
        &[],
        primary_group,
        ctx,
        faults,
    )
    .await;
    PostProcResult::Failed {
        reason,
        stages,
        script_log,
    }
}

struct PublishBlockingOutcome {
    final_dir: PathBuf,
    final_files: Vec<PathBuf>,
    updated_job: JobRecord,
    injected_commit_fault: bool,
    publish_method: &'static str,
    publish_db_us: u64,
    publish_rename_us: u64,
    cleanup_us: u64,
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn stage_and_publish_output(
    cfg: &Config,
    store: &Arc<StateStore>,
    file_snapshot: &mut JobFileSnapshot<'_>,
    job: &mut JobRecord,
    verifying_baseline: Option<&JobRecord>,
    primary_group: &str,
    faults: &FaultInjector,
    cancel: Arc<AtomicBool>,
    publish_lock: Option<Arc<parking_lot::Mutex<()>>>,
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
    mut pp_perf: PostProcPerfSnapshot,
) -> Result<PostProcResult> {
    let full_publish_start = Instant::now();
    super::sync_live_user_edits_with_baseline(store, job, verifying_baseline);
    super::check_destination_space(cfg, job).await?;

    // Step 3: Gather candidate files & evaluate sorting/deobfuscation plans BEFORE creating
    // staging links so same-FS directory-level fast paths can avoid O(N) hardlink+unlink loops.
    let local_publish_staging = job.work_dir.join(format!("_PUBLISH_{}", job.nzo_id));
    if local_publish_staging.exists() {
        let _ = std::fs::remove_dir_all(&local_publish_staging);
    }

    // Gather files to publish alongside their source root so relative subdirectory structure
    // is preserved whenever `flat_unpack == false`.
    let mut candidate_files: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut unpack_scan = UnpackStagingScan::default();
    let mut skipped_unpack_files: Vec<PathBuf> = Vec::new();
    if extracted_any {
        if !unpack_staging.is_dir() {
            return Err(NzbError::Storage(
                "Unpack staging directory disappeared before publish".into(),
            ));
        }
        unpack_scan = scan_unpack_staging_tree(&unpack_staging)?;
        for ef in &expected_extracted_files {
            if job.pp_level.as_i32() >= PostProcessLevel::Unpack.as_i32() && is_rar_rev_file(ef) {
                continue;
            }
            if is_unpack_staging_appledouble_junk(&unpack_staging, ef) {
                continue;
            }
            let known_regular =
                !unpack_scan.has_non_regular_entries && unpack_scan.files.binary_search(ef).is_ok();
            if !known_regular && !ef.is_file() {
                return Err(NzbError::Storage(format!(
                    "Extracted file disappeared from unpack staging before publish: {}",
                    ef.file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "unknown".into())
                )));
            }
        }
        for f in &unpack_scan.files {
            if (job.pp_level.as_i32() >= PostProcessLevel::Unpack.as_i32() && is_rar_rev_file(f))
                || is_unpack_staging_appledouble_junk(&unpack_staging, f)
            {
                skipped_unpack_files.push(f.clone());
                continue;
            }
            candidate_files.push((unpack_staging.clone(), f.clone()));
        }
    }
    let mut unpack_candidate_count = candidate_files.len();

    let intact_downloaded_paths = file_snapshot.collect_intact_prefix_paths(&job.work_dir, true);
    let archive_source_index = PathMatchIndex::from_set(&archive_source_files);
    let work_files = list_non_meta_files(&job.work_dir)?;
    for f in work_files {
        let is_par2 = cfg.enable_par_cleanup
            && !claimed_protected_paths.contains(&f)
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
    // Join only complete payloads. Keep the originals intact for retries until
    // publication succeeds, and stage the results through the normal safety checks.
    let mut _joined_staging = None;
    if (cfg.enable_filejoin || cfg.enable_tsjoin)
        && job.pp_level.as_i32() >= PostProcessLevel::Unpack.as_i32()
        && (!cfg.only_process_verified || verified_ok)
        && partial_broken_reasons.is_empty()
        && broken_output_files.is_empty()
    {
        let joined = join::assemble(&job.work_dir, &candidate_files, cfg, cancel.clone()).await?;
        if !joined.outputs.is_empty() {
            if job.pp_level == PostProcessLevel::Delete {
                candidate_files.retain(|(_, path)| !joined.sources.contains(path));
                unpack_candidate_count = candidate_files
                    .iter()
                    .take_while(|(root, _)| root == &unpack_staging)
                    .count();
            }
            stages.push(StageLogEntry {
                name: "Join".into(),
                actions: vec![format!(
                    "Joined {} parts into {} files",
                    joined.sources.len(),
                    joined.outputs.len()
                )],
            });
            candidate_files.extend(joined.outputs);
            _joined_staging = joined.staging;
        }
    }
    let has_work_dir_candidates = candidate_files.len() > unpack_candidate_count;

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

    // Apply Sorting, Deobfuscation & Magic-byte extension recovery (in memory first!)
    let mut planned: Vec<PlannedPublishFile> = Vec::with_capacity(candidate_files.len());
    let mut deobf_renames: Vec<String> = Vec::new();
    let mut multipart = multipart::Sequences::default();
    for (idx, (root_dir, src)) in candidate_files.into_iter().enumerate() {
        let from_unpack_staging = idx < unpack_candidate_count;
        let fsize = match std::fs::metadata(&src) {
            Ok(meta) if meta.is_file() => meta.len(),
            _ => {
                return Err(NzbError::Storage(format!(
                    "Staged candidate file disappeared before publish: {}",
                    src.file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "unknown".into())
                )));
            }
        };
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
        if let Some(rule) = plan.matched_rule.as_deref() {
            multipart.record(cfg, rule, fsize, &rel_out, idx);
        }
        validate_safe_publish_rel_path(&local_publish_staging, &rel_out)?;
        planned.push(PlannedPublishFile {
            root_dir,
            src,
            rel_out,
            from_unpack_staging,
        });
    }
    multipart.apply(
        cfg,
        &local_publish_staging,
        &mut planned,
        &mut deobf_renames,
    )?;
    if !deobf_renames.is_empty() {
        tracing::info!(
            component = "postproc",
            nzo_id = %job.nzo_id,
            count = deobf_renames.len(),
            renames = %format_capped_list(&deobf_renames, 15),
            "Applied deobfuscation/sorting renames"
        );
    }

    // Check Path B eligibility: direct multi-file download in `job.work_dir` with zero renames,
    // zero `.broken` suffixes, zero `rel_out` collisions, `!omit_subdir`, and `!force_cross_device_copy`.
    let (_, omit_subdir_preview) = resolve_job_target_dir(cfg, &job.category);
    let use_non_mutating_work_dir_plan = !extracted_any
        && !omit_subdir_preview
        && !faults.force_cross_device_copy.load(Ordering::SeqCst)
        && !faults.simulate_different_target_fs.load(Ordering::SeqCst)
        && !planned.is_empty()
        && {
            let mut seen_rels: HashSet<&Path> = HashSet::with_capacity(planned.len());
            planned.iter().all(|item| {
                !item.from_unpack_staging
                    && item.src.strip_prefix(&job.work_dir).ok() == Some(item.rel_out.as_path())
                    && seen_rels.insert(item.rel_out.as_path())
            })
        };

    let mut publish_on_target_fs = false;
    let mut moved_from_unpack_staging = false;
    let mut did_direct_rename_unpack = false;
    let mut staged_cross_fs_copy = false;
    let publish_staging: PathBuf;
    let staged_count: usize;
    let cleanup: CleanupReport;
    let retained_rel_paths: Vec<PathBuf>;
    let has_exact_retained_rels: bool;

    if use_non_mutating_work_dir_plan {
        publish_staging = local_publish_staging.clone();
        staged_count = planned.len();
        let src_and_rels: Vec<(PathBuf, PathBuf)> = planned
            .iter()
            .map(|item| (item.src.clone(), item.rel_out.clone()))
            .collect();
        let (rep, rels) =
            evaluate_cleanup_plan_non_mutating(&local_publish_staging, &src_and_rels, cfg)?;
        cleanup = rep;
        retained_rel_paths = rels;
        has_exact_retained_rels = true;
    } else {
        publish_staging = if unpack_on_target_fs && extracted_any {
            if let Some(remote_publish) = try_prepare_target_fs_publish_staging(cfg, job) {
                remote_staging_guard.track(remote_publish.clone());
                publish_on_target_fs = true;
                remote_publish
            } else {
                std::fs::create_dir_all(&local_publish_staging)?;
                local_publish_staging.clone()
            }
        } else {
            std::fs::create_dir_all(&local_publish_staging)?;
            local_publish_staging.clone()
        };

        // Path A: When ALL candidate files originate from `unpack_staging` on the same staging FS
        // (`unpack_on_target_fs == publish_on_target_fs`), share a single `direct_src_dir`
        // (`unpack_staging` itself or `unpack_staging/<unwrapped_wrapper>`) with zero file renames
        // and no extra uncollected files other than skipped `.rev` / AppleDouble junk, prune the
        // skipped junk and `rename(&direct_src_dir, &publish_staging)` in O(1)!
        let mut staged_files: Vec<PathBuf> = Vec::with_capacity(planned.len());
        let can_direct_rename_unpack = extracted_any
            && !has_work_dir_candidates
            && !unpack_scan.has_non_regular_entries
            && !planned.is_empty()
            && unpack_on_target_fs == publish_on_target_fs
            && {
                let direct_src_dir = &planned[0].root_dir;
                let valid_src_root = direct_src_dir == &unpack_staging
                    || direct_src_dir.parent() == Some(unpack_staging.as_path());
                if !valid_src_root {
                    false
                } else {
                    let mut seen_rels: HashSet<&Path> = HashSet::with_capacity(planned.len());
                    let all_identity = planned.iter().all(|item| {
                        item.from_unpack_staging
                            && &item.root_dir == direct_src_dir
                            && item.src.strip_prefix(direct_src_dir).ok()
                                == Some(item.rel_out.as_path())
                            && seen_rels.insert(item.rel_out.as_path())
                    });
                    if !all_identity {
                        false
                    } else {
                        let total_in_root = unpack_scan
                            .files
                            .iter()
                            .filter(|p| p.starts_with(direct_src_dir))
                            .count();
                        let skipped_in_root = skipped_unpack_files
                            .iter()
                            .filter(|p| p.starts_with(direct_src_dir))
                            .count();
                        planned.len().saturating_add(skipped_in_root) == total_in_root
                    }
                }
            };

        if can_direct_rename_unpack {
            let direct_src_dir = planned[0].root_dir.clone();
            let retained_srcs: Vec<PathBuf> = planned.iter().map(|item| item.src.clone()).collect();
            let rename_res = prepare_direct_unpack_dir_for_rename(
                &direct_src_dir,
                &skipped_unpack_files,
                &unpack_scan.subdirs,
                &retained_srcs,
            )
            .and_then(|()| {
                std::fs::remove_dir(&publish_staging)?;
                match std::fs::rename(&direct_src_dir, &publish_staging) {
                    Ok(()) => Ok(()),
                    Err(err) => {
                        let _ = std::fs::create_dir_all(&publish_staging);
                        Err(err)
                    }
                }
            });
            if rename_res.is_ok() {
                did_direct_rename_unpack = true;
                moved_from_unpack_staging = true;
                if direct_src_dir == unpack_staging
                    || std::fs::remove_dir_all(&unpack_staging).is_ok()
                {
                    remote_staging_guard.disarm(&unpack_staging);
                }
                for item in &planned {
                    staged_files.push(publish_staging.join(&item.rel_out));
                }
            }
        }

        if !did_direct_rename_unpack {
            if !publish_staging.is_dir() {
                std::fs::create_dir_all(&publish_staging)?;
            }
            let mut created_dirs: HashSet<PathBuf> =
                HashSet::with_capacity(planned.len().min(32) + 2);
            created_dirs.insert(publish_staging.clone());

            for item in &planned {
                let dest = resolve_safe_publish_staging_dest(&publish_staging, &item.rel_out)?;
                if let Some(p) = dest.parent() {
                    if !created_dirs.contains(p) {
                        std::fs::create_dir_all(p)?;
                        created_dirs.insert(p.to_path_buf());
                    }
                }
                if item.from_unpack_staging
                    && unpack_on_target_fs == publish_on_target_fs
                    && item.src.starts_with(&unpack_staging)
                {
                    moved_from_unpack_staging = true;
                    stage_ephemeral_unpack_file(&item.src, &dest)?;
                } else {
                    if paths_on_different_filesystems(&item.src, &publish_staging) {
                        staged_cross_fs_copy = true;
                    }
                    stage_file_hardlink_or_copy(&item.src, &dest)?;
                }
                staged_files.push(dest);
            }
        }

        staged_count = staged_files.len();
        cleanup = run_cleanup_and_checks(&publish_staging, cfg)?;
        let rels: Vec<PathBuf> = cleanup
            .retained_files
            .iter()
            .filter_map(|p| p.strip_prefix(&publish_staging).ok().map(Path::to_path_buf))
            .collect();
        has_exact_retained_rels = rels.len() == cleanup.retained_files.len();
        retained_rel_paths = rels;
    }

    // Step 4: Cleanup & Unwanted Extensions Check on Final Files
    let expected_after_cleanup = staged_count.saturating_sub(cleanup.removed_files.len());
    if cleanup.retained_files.len() + cleanup.errors.len() < expected_after_cleanup {
        let _ = std::fs::remove_dir_all(&publish_staging);
        if unpack_on_target_fs || moved_from_unpack_staging {
            let _ = std::fs::remove_dir_all(&unpack_staging);
        }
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
                if unpack_on_target_fs || moved_from_unpack_staging {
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
                if unpack_on_target_fs || moved_from_unpack_staging {
                    let _ = std::fs::remove_dir_all(&unpack_staging);
                }
                script_ctx.unwanted_ext = true;
                return Ok(fail_postproc_with_script(
                    cfg,
                    job,
                    3,
                    primary_group,
                    &script_ctx,
                    faults,
                    msg,
                    stages,
                )
                .await);
            }
            UnwantedExtAction::Off => {}
        }
    }

    // Step 5: Atomic / Cross-Volume Publish to Category Target Directory
    if cancel.load(Ordering::Acquire) {
        let _ = std::fs::remove_dir_all(&publish_staging);
        if moved_from_unpack_staging {
            let _ = std::fs::remove_dir_all(&unpack_staging);
        }
        return Err(NzbError::Cancelled);
    }
    if job.status != JobStatus::Moving {
        job.status = JobStatus::Moving;
        crate::postproc::priority::stage(job.status);
        let t_db = Instant::now();
        let _ = store.update_job_progress(job);
        let db_us = u64::try_from(t_db.elapsed().as_micros()).unwrap_or(u64::MAX);
        pp_perf.db_commit_us = pp_perf.db_commit_us.saturating_add(db_us);
    }
    let (target_base, omit_subdir) = resolve_job_target_dir(cfg, &job.category);
    if let Err(err) = assert_within_allowed_roots(&target_base, &cfg.effective_root_dirs()) {
        let _ = std::fs::remove_dir_all(&publish_staging);
        if moved_from_unpack_staging {
            let _ = std::fs::remove_dir_all(&unpack_staging);
        }
        return Err(err);
    }

    if faults.disk_full_complete.load(Ordering::SeqCst) {
        let _ = std::fs::remove_dir_all(&publish_staging);
        if moved_from_unpack_staging {
            let _ = std::fs::remove_dir_all(&unpack_staging);
        }
        return Err(NzbError::DiskFull(
            "Injected fault: complete destination disk full".into(),
        ));
    }
    if faults.fail_at_publish_start.load(Ordering::SeqCst) {
        let _ = std::fs::remove_dir_all(&publish_staging);
        if moved_from_unpack_staging {
            let _ = std::fs::remove_dir_all(&unpack_staging);
        }
        return Err(NzbError::Storage(
            "Injected fault: crash at publish start".into(),
        ));
    }

    super::ensure_publish_target(cfg, &target_base, &cancel).await?;

    let force_cross = faults.force_cross_device_copy.load(Ordering::SeqCst);
    let fail_after_publish = faults
        .fail_after_publish_before_commit
        .load(Ordering::SeqCst);
    let has_script = (if partial_broken_reasons.is_empty() {
        !cfg.postproc_success_scripts.is_empty()
    } else {
        !cfg.postproc_failure_scripts.is_empty()
    }) || {
        let s = job.script.trim();
        !s.is_empty() && !s.eq_ignore_ascii_case("none") && !s.eq_ignore_ascii_case("default")
    };
    let desired_dest = if omit_subdir {
        target_base.clone()
    } else {
        target_base.join(cfg.folder_component(&nzbrush_core::nzb::sanitize_dir_name(&job.name)))
    };
    let try_direct_work_dir_rename = use_non_mutating_work_dir_plan
        && !omit_subdir
        && !force_cross
        && !faults.simulate_different_target_fs.load(Ordering::SeqCst)
        && !retained_rel_paths.is_empty()
        && job.work_dir.parent().is_some()
        && !paths_overlap(&job.work_dir, &desired_dest)
        && !paths_on_different_filesystems(&job.work_dir, &target_base);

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
    let desired_dest_c = desired_dest.clone();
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
    #[cfg(unix)]
    let publish_mode = nzbrush_core::config::parse_publish_permissions(&cfg.permissions);
    #[cfg(not(unix))]
    let publish_mode: Option<u32> = None;
    let marker_name = cfg.nomedia_marker.trim().to_owned();
    let target_base_c = target_base.clone();
    let policy = cfg.publish_conflict;
    let folder_rename = cfg.folder_rename;
    let partial_output = partial_reason.is_some();
    let span = tracing::Span::current();

    let publish_res = crate::postproc::priority::spawn_blocking(move || {
        let _enter = span.enter();
        let publish_lock_ref = publish_lock.as_deref();
        let _marker = super::fs_ops::marker::acquire(
            &target_base_c,
            &marker_name,
            if omit_subdir { &retained_rel_paths } else { &[] },
            &job_snap.nzo_id,
        );
        let mut remote_staging_guard = remote_staging_guard;
        let mut used_direct_work_dir_rename = false;
        let dest_cross_fs =
            force_cross || paths_on_different_filesystems(&staging_c, &target_base_c);
        let work_dir_cross_fs =
            force_cross || paths_on_different_filesystems(&work_dir_c, &target_base_c);
        let mut stash_dir = PathBuf::new();
        let mut stashed_moves: Vec<(PathBuf, PathBuf)> = Vec::new();
        let rename_start = Instant::now();

        let mut publication = None;
        let published_outcome: Result<(PathBuf, Option<Vec<PathBuf>>)> =
            if omit_subdir || !folder_rename || policy != PublishConflict::Rename {
                if !has_exact_retained_rels || retained_rel_paths.len() != expected_publish_count {
                    return Err(NzbError::Storage("Incomplete publish plan".into()));
                }
                let src = if use_non_mutating_work_dir_plan {
                    &work_dir_c
                } else {
                    &staging_c
                };
                if desired_dest_c.starts_with(&work_dir_c)
                    || (!omit_subdir && paths_overlap(&work_dir_c, &desired_dest_c))
                {
                    return Err(NzbError::Storage("Output overlaps working directory".into()));
                }
                // A broken release can be kept, but must not replace a good one.
                let policy = if partial_output && policy == PublishConflict::Overwrite {
                    PublishConflict::Fail
                } else {
                    policy
                };
                let batch = fs_ops::conflict::Publication::begin(
                    src, &retained_rel_paths, &desired_dest_c, omit_subdir, policy,
                    folder_rename, force_cross, !use_non_mutating_work_dir_plan,
                    &cancel_pub, publish_lock_ref, Some(&store_pub),
                )?;
                let files = batch.published_files();
                publication = Some(batch);
                Ok((desired_dest_c.clone(), Some(files)))
            } else if use_non_mutating_work_dir_plan {
                if try_direct_work_dir_rename {
                    if cancel_pub.load(Ordering::Acquire) {
                        Err(NzbError::Cancelled)
                    } else {
                        let work_parent = work_dir_c
                            .parent()
                            .unwrap_or_else(|| Path::new("."))
                            .to_path_buf();
                        stash_dir = work_parent.join(format!(
                            ".nzbrush_pubstash_{}",
                            nzbrush_core::nzb::sanitize_filename(&job_snap.nzo_id)
                        ));
                        match stash_unretained_work_dir_entries(
                            &work_dir_c,
                            &stash_dir,
                            &retained_rel_paths,
                        ) {
                            Ok(moves) => {
                                let direct_res = {
                                    let _pub_guard = publish_lock_ref.map(|m| m.lock());
                                    if cancel_pub.load(Ordering::Acquire) {
                                        Err(NzbError::Cancelled)
                                    } else {
                                        let dest_c = unique_dir_path(&desired_dest_c);
                                        if !paths_overlap(&work_dir_c, &dest_c)
                                            && std::fs::rename(&work_dir_c, &dest_c).is_ok()
                                        {
                                            Ok(Some(dest_c))
                                        } else {
                                            Ok(None)
                                        }
                                    }
                                };
                                match direct_res {
                                    Err(err) => {
                                        restore_work_dir_stash(&moves, &stash_dir);
                                        Err(err)
                                    }
                                    Ok(Some(dest_c)) => {
                                        used_direct_work_dir_rename = true;
                                        stashed_moves = moves;
                                        Ok((dest_c, None))
                                    }
                                    Ok(None) => {
                                        // Cross-mount `EXDEV` or directory rename failure: restore `work_dir_c`
                                        // completely, then stage retained files into `staging_c` and publish!
                                        restore_work_dir_stash(&moves, &stash_dir);
                                        stage_retained_from_work_dir_and_publish(
                                            &work_dir_c,
                                            &staging_c,
                                            &desired_dest_c,
                                            &job_snap.nzo_id,
                                            &retained_rel_paths,
                                            force_cross,
                                            &cancel_pub,
                                            publish_lock_ref,
                                        )
                                    }
                                }
                            }
                            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                                Err(NzbError::Storage(err.to_string()))
                            }
                            Err(_) => stage_retained_from_work_dir_and_publish(
                                &work_dir_c,
                                &staging_c,
                                &desired_dest_c,
                                &job_snap.nzo_id,
                                &retained_rel_paths,
                                force_cross,
                                &cancel_pub,
                                publish_lock_ref,
                            ),
                        }
                    }
                } else {
                    stage_retained_from_work_dir_and_publish(
                        &work_dir_c,
                        &staging_c,
                        &desired_dest_c,
                        &job_snap.nzo_id,
                        &retained_rel_paths,
                        force_cross,
                        &cancel_pub,
                        publish_lock_ref,
                    )
                }
            } else {
                let r = publish_directory_unique(
                    &staging_c,
                    &desired_dest_c,
                    &job_snap.nzo_id,
                    force_cross,
                    &cancel_pub,
                    publish_lock_ref,
                );
                if r.is_ok() {
                    remote_staging_guard.disarm(&staging_c);
                }
                r.map(|dest_c| (dest_c, None))
            };

        let (dest_c, published_files_opt) = match published_outcome {
            Ok(v) => v,
            Err(err) => {
                if matches!(err, NzbError::Cancelled) {
                    let _ = std::fs::remove_dir_all(&staging_c);
                }
                return Err(err);
            }
        };

        if fail_after_publish {
            if publication.is_some() {
                // This path has an undo log. Drop it without setting job.published.
                return Err(NzbError::Storage("Injected fault: crash after publish before DB commit".into()));
            }
            if used_direct_work_dir_rename && stash_dir.exists() {
                let _ = std::fs::remove_dir_all(&stash_dir);
            }
            // Preserve fault-injection point between publish and DB commit.
            return Ok(PublishBlockingOutcome {
                final_dir: dest_c,
                final_files: Vec::new(),
                updated_job: job_snap,
                injected_commit_fault: true,
                publish_method: "fault_injected",
                publish_db_us: 0,
                publish_rename_us: 0,
                cleanup_us: 0,
            });
        }

        let final_files = match published_files_opt {
            Some(files) => files,
            None => {
                if !dest_c.is_dir() {
                    if used_direct_work_dir_rename {
                        restore_work_dir_stash(&stashed_moves, &stash_dir);
                    }
                    return Err(NzbError::Storage(
                        "Published destination directory missing after publish".into(),
                    ));
                }
                if has_exact_retained_rels {
                    let mut files: Vec<PathBuf> =
                        retained_rel_paths.iter().map(|r| dest_c.join(r)).collect();
                    if publish_on_target_fs {
                        files.retain(|f| f.is_file());
                    }
                    files.sort();
                    files
                } else {
                    collect_files_recursive(&dest_c)?
                }
            }
        };
        let skipped = publication.as_ref().map_or(0, |batch| batch.skipped);
        #[cfg(unix)]
        let shared = publication.as_ref().is_some_and(|batch| batch.shared);
        if final_files.len() + skipped < expected_publish_count {
            if publication.is_some() {
                return Err(NzbError::Storage("Incomplete publication".into()));
            }
            if used_direct_work_dir_rename {
                if std::fs::rename(&dest_c, &work_dir_c).is_ok() {
                    restore_work_dir_stash(&stashed_moves, &stash_dir);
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
        let publish_rename_us =
            u64::try_from(rename_start.elapsed().as_micros()).unwrap_or(u64::MAX);
        let mut all_stages = pre_publish_stages;
        all_stages.push(StageLogEntry {
            name: "Move".into(),
            actions: vec![format!(
                "Published {} file(s) to {}",
                final_files.len(),
                dest_c.display()
            )],
        });

        if skipped > 0 {
            all_stages.push(StageLogEntry {
                name: "Move".into(),
                actions: vec![format!("Skipped {skipped} existing file(s)")],
            });
        }
        job_snap.final_dir = Some(dest_c.clone());
        job_snap.published = true;
        job_snap.stage_log.extend(all_stages);
        if has_script && (skipped == 0 || !final_files.is_empty()) {
            job_snap.status = JobStatus::RunningScript;
        }
        let db_commit_start = Instant::now();
        if let Err(db_err) = store_pub.update_published_job(&job_snap, &final_files,omit_subdir || shared) {
            if used_direct_work_dir_rename && std::fs::rename(&dest_c, &work_dir_c).is_ok() {
                restore_work_dir_stash(&stashed_moves, &stash_dir);
            }
            return Err(db_err);
        }
        let publish_db_us = u64::try_from(db_commit_start.elapsed().as_micros())
            .unwrap_or(u64::MAX)
            .max(1);
        if let Some(batch) = publication {
            batch.commit();
            if !use_non_mutating_work_dir_plan {
                let _ = std::fs::remove_dir_all(&staging_c);
                remote_staging_guard.disarm(&staging_c);
            }
        }

        let publish_method = if used_direct_work_dir_rename {
            "direct_work_dir_rename"
        } else if use_non_mutating_work_dir_plan {
            if work_dir_cross_fs {
                "cross_fs_copy"
            } else {
                "hardlink"
            }
        } else if dest_cross_fs || staged_cross_fs_copy {
            "cross_fs_copy"
        } else if did_direct_rename_unpack {
            "direct_unpack_dir_rename"
        } else if moved_from_unpack_staging {
            "staging_rename"
        } else {
            "hardlink"
        };

        // Clean up temporary staging, stash & work directory only AFTER `published = true` is durable.
        // Keep `unpack_c` removal synchronous so zero `.nzbrush_*` directories ever exist in
        // `target_base` (`complete_dir`) when publish returns; atomically rename `work_dir_c` (and
        // `stash_dir`) in `download_dir` to `.nzbrush_trash_gc_*` tombstones for background GC.
        let cleanup_start = Instant::now();
        let _ = std::fs::remove_dir_all(&unpack_c);
        remote_staging_guard.disarm(&unpack_c);
        if used_direct_work_dir_rename && stash_dir.exists() {
            super::async_gc::retire_work_dir_after_publish(&stash_dir, Some(&target_base_c));
        }
        #[cfg(unix)]
        if let Some(mode) = publish_mode {
            // Drop staging hardlinks before checking link counts. Never chmod a
            // published inode that still has another name outside the job.
            if !used_direct_work_dir_rename {
                let _ = std::fs::remove_dir_all(&work_dir_c);
            }
            super::fs_ops::permissions::apply(&dest_c, &final_files, omit_subdir || shared, mode);
        }
        if publish_mode.is_none() {
            super::async_gc::retire_work_dir_after_publish(&work_dir_c, Some(&target_base_c));
        }
        let cleanup_us = u64::try_from(cleanup_start.elapsed().as_micros()).unwrap_or(u64::MAX);

        Ok::<_, NzbError>(PublishBlockingOutcome {
            final_dir: dest_c,
            final_files,
            updated_job: job_snap,
            injected_commit_fault: false,
            publish_method,
            publish_db_us,
            publish_rename_us,
            cleanup_us,
        })
    })
    .await
    .map_err(|je| NzbError::Storage(format!("Publish worker panicked: {je}")))??;

    let PublishBlockingOutcome {
        final_dir,
        final_files,
        updated_job,
        injected_commit_fault,
        publish_method,
        publish_db_us,
        publish_rename_us,
        cleanup_us,
    } = publish_res;
    if injected_commit_fault {
        // Record final_dir on job so caller can test crash between publish and DB commit
        job.final_dir = Some(final_dir);
        job.published = true;
        return Err(NzbError::Storage(
            "Injected fault: crash after publish before DB commit".into(),
        ));
    }
    *job = updated_job;
    let full_publish_d = full_publish_start.elapsed();
    let full_publish_ms = (full_publish_d.as_millis() as u64).max(1);
    pp_perf.publish_ms = full_publish_ms;
    pp_perf.publish_rename_ms = publish_rename_us / 1000;
    pp_perf.cleanup_ms = cleanup_us / 1000;
    pp_perf.publish_method = Some(publish_method.to_string());
    pp_perf.db_commit_us = pp_perf.db_commit_us.saturating_add(publish_db_us);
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
        publish_method,
        elapsed_ms = full_publish_ms,
        par2_verify_ms = pp_perf.par2_verify_ms,
        par2_repair_ms = pp_perf.par2_repair_ms,
        sfv_rar_verify_ms = pp_perf.sfv_rar_verify_ms,
        unpack_ms = pp_perf.unpack_ms,
        completeness_ms = pp_perf.completeness_ms,
        publish_ms = pp_perf.publish_ms,
        publish_rename_ms = pp_perf.publish_rename_ms,
        cleanup_ms = pp_perf.cleanup_ms,
        "Published job output"
    );

    // Step 6: Post-Processing Script via `NZBRUSH_*` env vars
    let is_partial = partial_reason.is_some();
    let script_pp_status = if is_partial {
        partial_broken_pp_status.max(1)
    } else {
        0
    };
    let script_wall_start = Instant::now();
    let script_log = if final_files.is_empty()
        && cfg.publish_conflict == PublishConflict::Skip
        && expected_publish_count > 0
    {
        None
    } else {
        maybe_run_pp_script(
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
        .await
    };
    if script_log.is_some() {
        pp_perf.script_ms = (script_wall_start.elapsed().as_millis() as u64).max(1);
    }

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
            perf: Box::new(pp_perf),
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
        perf: Box::new(pp_perf),
    })
}
