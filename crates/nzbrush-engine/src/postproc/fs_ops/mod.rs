mod fast_copy;
pub(super) mod marker;
mod par2_scan;
#[cfg(unix)]
pub(super) mod permissions;
pub(super) mod priority;
mod sfv;

pub(super) use fast_copy::{
    copy_file_cancellable, prepare_direct_unpack_dir_for_rename, restore_work_dir_stash,
    stage_ephemeral_unpack_file, stash_unretained_work_dir_entries,
};
#[cfg(test)]
pub(super) use fast_copy::{copy_remaining_read_write, try_copy_via_range_fn, RangeCopyOutcome};

pub(super) use par2_scan::collect_intact_prefix_paths_with_summaries;
pub(crate) use par2_scan::{
    collect_intact_prefix_paths, collect_intact_prefix_paths_for_files, is_par2_file_path,
    is_primary_par2_file_path,
};
#[allow(unused_imports)]
pub(super) use par2_scan::{find_par2_files, find_par2_files_with_intact};
#[allow(unused_imports)]
pub(super) use sfv::{
    decode_cp1252, find_sfv_files, has_unsafe_sfv_path, select_best_case_insensitive_match,
    sfv_entry_subdir_lower, split_sfv_lines, verify_sfv_files, SfvVerifyReport,
};

use nzbrush_core::category::{extract_filename_category_prefix, resolve_category_dir};
use nzbrush_core::config::Config;
use nzbrush_core::error::{NzbError, Result};
use nzbrush_core::nzb::extract_braced_password;
use nzbrush_core::par2::Par2VerifyReport;
use nzbrush_core::sorting::{assert_within_allowed_roots, collect_files_recursive};
use nzbrush_core::state::strip_dedup_filename_suffix;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

/// Returns `true` when the remainder after a leading `{{...}}` contains real title content
/// (not empty and not solely an `.nzb` / container extension).
fn remainder_has_title_content(rest: &str) -> bool {
    let mut s = rest.trim();
    for ext in [
        ".nzb.gz", ".nzb.bz2", ".nzb", ".zip", ".rar", ".7z", ".gz", ".bz2",
    ] {
        let bytes = s.as_bytes();
        let ext_bytes = ext.as_bytes();
        if bytes.len() >= ext_bytes.len()
            && bytes[bytes.len() - ext_bytes.len()..].eq_ignore_ascii_case(ext_bytes)
        {
            s = s[..bytes.len() - ext_bytes.len()].trim();
            break;
        }
    }
    !s.is_empty()
}

/// Separate a leading `{{category}}` prefix from a filename or job name ONLY when non-empty title
/// content follows the prefix (ignoring trailing `.nzb`/container extensions). For inputs like
/// `{{OnlyPass}}.nzb`, returns `(None, trimmed)` so the braced token stays available for password
/// extraction instead of being misclassified as a category.
pub(crate) fn split_leading_category_prefix(raw: &str) -> (Option<String>, String) {
    let trimmed = raw.trim();
    if let Some((cat, rest)) = extract_filename_category_prefix(trimmed) {
        if remainder_has_title_content(&rest) {
            return (Some(cat), rest);
        }
    }
    (None, trimmed.to_string())
}

/// Extract a braced `{{password}}` from a filename or job title AFTER stripping any leading
/// `{{category}}` prefix.
pub(crate) fn extract_braced_password_after_cat_prefix(raw: &str) -> Option<String> {
    let (_, without_cat) = split_leading_category_prefix(raw);
    extract_braced_password(&without_cat)
}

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
                let trimmed_len = matched.trim_end_matches(|c: char| c.is_whitespace()).len();
                let candidate = &matched[..trimmed_len];
                out.push_str(before);
                out.push_str(path_replacement(candidate));
                rest = &tail[trimmed_len..];
            } else {
                let step = idx + rest[idx..].chars().next().map_or(0, char::len_utf8);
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
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '\'' | '"' | ')' | ']' | ',' | ';')
                })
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

pub(crate) fn resolve_job_target_dir(cfg: &Config, category: &str) -> (PathBuf, bool) {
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
#[cfg(test)]
pub(super) fn publish_directory(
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

/// Publish `src_dir` into the first available unique slot derived from `desired_dest_dir`.
///
/// Acquires `publish_lock` ONLY around `unique_dir_path` + atomic `std::fs::rename` so two
/// concurrent post-processing workers with identical job names can never claim the same slot or
/// clobber each other, while slow cross-filesystem copies run in parallel into job-scoped
/// `._nzbrush_tmp_<nzo_id>` staging directories without holding `publish_lock`.
pub(crate) fn publish_directory_unique(
    src_dir: &Path,
    desired_dest_dir: &Path,
    nzo_id: &str,
    force_cross_fs: bool,
    cancel: &AtomicBool,
    publish_lock: Option<&parking_lot::Mutex<()>>,
) -> Result<PathBuf> {
    if cancel.load(Ordering::Acquire) {
        return Err(NzbError::Cancelled);
    }
    if !force_cross_fs {
        let _guard = publish_lock.map(|m| m.lock());
        if cancel.load(Ordering::Acquire) {
            return Err(NzbError::Cancelled);
        }
        let dest_dir = unique_dir_path(desired_dest_dir);
        if std::fs::rename(src_dir, &dest_dir).is_ok() {
            return Ok(dest_dir);
        }
    }
    let parent = desired_dest_dir.parent().unwrap_or_else(|| Path::new("."));
    let tmp_name = format!(
        "._nzbrush_tmp_{}",
        nzbrush_core::nzb::sanitize_filename(nzo_id)
    );
    let tmp_dest = parent.join(tmp_name);
    if tmp_dest.exists() {
        let _ = std::fs::remove_dir_all(&tmp_dest);
    }
    if let Err(err) = copy_dir_recursive_cancellable(src_dir, &tmp_dest, cancel) {
        let _ = std::fs::remove_dir_all(&tmp_dest);
        return Err(err);
    }
    let dest_dir = {
        let _guard = publish_lock.map(|m| m.lock());
        if cancel.load(Ordering::Acquire) {
            let _ = std::fs::remove_dir_all(&tmp_dest);
            return Err(NzbError::Cancelled);
        }
        let dest_dir = unique_dir_path(desired_dest_dir);
        if let Err(err) = std::fs::rename(&tmp_dest, &dest_dir) {
            let _ = std::fs::remove_dir_all(&tmp_dest);
            return Err(err.into());
        }
        dest_dir
    };
    let _ = std::fs::remove_dir_all(src_dir);
    Ok(dest_dir)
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

#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn move_dir_contents(
    src_dir: &Path,
    dest_dir: &Path,
    nzo_id: &str,
    force_cross_fs: bool,
    cancel: &AtomicBool,
) -> Result<Vec<PathBuf>> {
    move_dir_contents_locked(src_dir, dest_dir, nzo_id, force_cross_fs, cancel, None)
}

pub(crate) fn move_dir_contents_locked(
    src_dir: &Path,
    dest_dir: &Path,
    nzo_id: &str,
    force_cross_fs: bool,
    cancel: &AtomicBool,
    publish_lock: Option<&parking_lot::Mutex<()>>,
) -> Result<Vec<PathBuf>> {
    if cancel.load(Ordering::Acquire) {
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

    if force_cross_fs {
        for src in files {
            if cancel.load(Ordering::Acquire) {
                return Err(NzbError::Cancelled);
            }
            let rel = src.strip_prefix(src_dir).unwrap_or(&src).to_path_buf();
            cross_fs_files.push((src, rel));
        }
    } else {
        // Hold `publish_lock` across the entire same-FS rename batch so companion files
        // belonging to the same job (e.g. `episode01.mkv` + `episode01.srt` + `.nfo`) get
        // consistent collision suffixes and cannot interleave with a concurrent flat publish.
        let _guard = publish_lock.map(|m| m.lock());
        for src in files {
            if cancel.load(Ordering::Acquire) {
                return Err(NzbError::Cancelled);
            }
            let rel = src.strip_prefix(src_dir).unwrap_or(&src).to_path_buf();
            let target = unique_file_path(&dest_dir.join(&rel));
            if let Some(p) = target.parent() {
                std::fs::create_dir_all(p)?;
            }
            if std::fs::rename(&src, &target).is_ok() {
                published.push(target);
            } else {
                cross_fs_files.push((src, rel));
            }
        }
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
            if cancel.load(Ordering::Acquire) {
                let _ = std::fs::remove_dir_all(&tmp_root);
                return Err(NzbError::Cancelled);
            }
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
        {
            let _guard = publish_lock.map(|m| m.lock());
            if cancel.load(Ordering::Acquire) {
                let _ = std::fs::remove_dir_all(&tmp_root);
                return Err(NzbError::Cancelled);
            }
            for (src, tmp_path, rel) in staged {
                if cancel.load(Ordering::Acquire) {
                    let _ = std::fs::remove_dir_all(&tmp_root);
                    return Err(NzbError::Cancelled);
                }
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
        }
        let _ = std::fs::remove_dir_all(&tmp_root);
    }

    if cancel.load(Ordering::Acquire) {
        return Err(NzbError::Cancelled);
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

pub(super) fn unique_dir_path(base: &Path) -> PathBuf {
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

pub(super) fn unique_file_path(base: &Path) -> PathBuf {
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

pub(crate) fn insert_normalized_path(set: &mut HashSet<PathBuf>, path: PathBuf) {
    if let Ok(canon) = std::fs::canonicalize(&path) {
        set.insert(canon);
    }
    set.insert(path);
}

pub(super) fn path_matches_path_set(set: &HashSet<PathBuf>, path: &Path) -> bool {
    if set.contains(path) {
        return true;
    }
    if let Ok(canon) = std::fs::canonicalize(path) {
        if set.contains(&canon) {
            return true;
        }
    }
    if path.is_file() {
        for candidate in set {
            if candidate.is_file() && paths_refer_to_same_file(path, candidate) {
                return true;
            }
        }
    }
    false
}

/// O(1) membership index for matching filesystem paths by exact path, canonical path, or Unix
/// `(dev, ino)` device+inode identity (avoiding `O(N * M)` linear `stat` scans in publish loops).
pub(crate) struct PathMatchIndex {
    exact: HashSet<PathBuf>,
    #[cfg(unix)]
    dev_inos: HashSet<(u64, u64)>,
}

impl PathMatchIndex {
    pub(crate) fn from_set(paths: &HashSet<PathBuf>) -> Self {
        let mut exact = HashSet::with_capacity(paths.len().saturating_mul(2));
        #[cfg(unix)]
        let mut dev_inos = HashSet::with_capacity(paths.len());

        for p in paths {
            exact.insert(p.clone());
            if let Ok(canon) = std::fs::canonicalize(p) {
                exact.insert(canon);
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if let Ok(meta) = std::fs::metadata(p) {
                    if meta.is_file() {
                        dev_inos.insert((meta.dev(), meta.ino()));
                    }
                }
            }
        }

        Self {
            exact,
            #[cfg(unix)]
            dev_inos,
        }
    }

    pub(crate) fn contains(&self, path: &Path) -> bool {
        if self.exact.is_empty() {
            return false;
        }
        if self.exact.contains(path) {
            return true;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if !self.dev_inos.is_empty() {
                if let Ok(meta) = std::fs::metadata(path) {
                    if meta.is_file() && self.dev_inos.contains(&(meta.dev(), meta.ino())) {
                        return true;
                    }
                }
            }
            false
        }
        #[cfg(not(unix))]
        {
            if let Ok(canon) = std::fs::canonicalize(path) {
                if self.exact.contains(&canon) {
                    return true;
                }
            }
            false
        }
    }
}

pub(super) fn paths_refer_to_same_dir(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

pub(super) fn dedup_base_key(filename: &str) -> String {
    strip_dedup_filename_suffix(filename)
        .unwrap_or_else(|| filename.to_string())
        .replace('\\', "/")
        .to_lowercase()
}

pub(super) fn path_rel_forward_slash(root: &Path, path: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    let rel_str = rel.to_string_lossy().replace('\\', "/");
    (!rel_str.is_empty()).then_some(rel_str)
}

pub(super) fn paths_refer_to_same_file(a: &Path, b: &Path) -> bool {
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

pub(super) fn normalize_lexical_path(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else if !matches!(
                    out.components().next_back(),
                    Some(Component::RootDir | Component::Prefix(_))
                ) {
                    out.push(comp.as_os_str());
                }
            }
            Component::Prefix(_) | Component::RootDir | Component::Normal(_) => {
                out.push(comp.as_os_str());
            }
        }
    }
    out
}

pub(super) fn paths_overlap(a: &Path, b: &Path) -> bool {
    let la = normalize_lexical_path(a);
    let lb = normalize_lexical_path(b);
    if la == lb || la.starts_with(&lb) || lb.starts_with(&la) {
        return true;
    }
    if let (Ok(ca), Ok(cb)) = (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        if ca == cb || ca.starts_with(&cb) || cb.starts_with(&ca) {
            return true;
        }
    }
    false
}

pub(crate) fn list_non_meta_files(dir: &Path) -> Result<Vec<PathBuf>> {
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

pub(super) fn append_broken_suffix(rel: &Path) -> PathBuf {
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

pub(super) fn collect_damaged_par2_paths(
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

/// Returns `true` when `a` and `b` both exist and reside on different filesystem devices.
/// Returns `false` if either path cannot be stat'd or on platforms without device IDs.
pub(super) fn paths_on_different_filesystems(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match (std::fs::metadata(a), std::fs::metadata(b)) {
            (Ok(ma), Ok(mb)) => ma.dev() != mb.dev(),
            _ => false,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (a, b);
        false
    }
}

/// Walk upward from `path` until an existing filesystem entry is found.
pub(super) fn nearest_existing_ancestor(path: &Path) -> Option<PathBuf> {
    let mut cur = path;
    loop {
        if cur.exists() {
            return Some(cur.to_path_buf());
        }
        cur = cur.parent()?;
    }
}

/// RAII guard that removes tracked hidden staging directories on drop unless explicitly disarmed.
/// Guarantees zero leaked `.nzbrush_unpack_*` / `.nzbrush_publish_*` directories in `target_base`
/// across all in-process early-return, pause, error, cancellation, and panic paths (hard-crash
/// leftovers after `SIGKILL`/power loss are swept by [`sweep_orphaned_target_fs_staging_dirs`]).
#[derive(Debug, Default)]
pub(super) struct StagingDirGuard {
    paths: Vec<PathBuf>,
}

impl StagingDirGuard {
    pub(super) fn new() -> Self {
        Self::default()
    }

    pub(super) fn track(&mut self, path: PathBuf) {
        if !self.paths.iter().any(|p| p == &path) {
            self.paths.push(path);
        }
    }

    pub(super) fn disarm(&mut self, path: &Path) {
        self.paths.retain(|p| p != path);
    }

    #[allow(dead_code)]
    pub(super) fn disarm_all(&mut self) {
        self.paths.clear();
    }
}

impl Drop for StagingDirGuard {
    fn drop(&mut self) {
        for p in self.paths.drain(..).rev() {
            let _ = std::fs::remove_dir_all(&p);
        }
    }
}

/// Stage a file into the publish staging directory.
///
/// Always tries `hard_link` first (0-copy, preserves `src`).
/// When `hard_link` fails and `allow_move_on_hardlink_unsupported` is `true` (ONLY for ephemeral
/// files inside remote `unpack_staging` on the target filesystem, NEVER for `work_dir` source
/// files), tries `rename` (still 0-copy on NFS/SMB/exFAT/FAT32 mounts lacking hardlink support).
/// Otherwise falls back to copying `src` to `dest`.
pub(super) fn stage_file_for_publish(
    src: &Path,
    dest: &Path,
    allow_move_on_hardlink_unsupported: bool,
) -> std::io::Result<()> {
    if std::fs::hard_link(src, dest).is_ok() {
        return Ok(());
    }
    if allow_move_on_hardlink_unsupported && std::fs::rename(src, dest).is_ok() {
        return Ok(());
    }
    std::fs::copy(src, dest)?;
    Ok(())
}

/// Stage a file via hard-link when on the same filesystem, falling back to a copy if hard-linking
/// is unsupported (e.g., exFAT/FAT32 or cross-device). Always preserves `src`.
pub(super) fn stage_file_hardlink_or_copy(src: &Path, dest: &Path) -> std::io::Result<()> {
    stage_file_for_publish(src, dest, false)
}

fn collect_allowed_target_dirs(cfg: &Config) -> Vec<PathBuf> {
    let allowed_roots = cfg.effective_root_dirs();
    let mut dirs = Vec::new();
    let mut seen = HashSet::new();
    let mut consider = |dir: PathBuf| {
        if !dir.is_dir() {
            return;
        }
        if assert_within_allowed_roots(&dir, &allowed_roots).is_err() {
            return;
        }
        let key = std::fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
        if seen.insert(key) {
            dirs.push(dir);
        }
    };
    consider(cfg.complete_dir.clone());
    for cat in &cfg.categories {
        let (dir, _) = resolve_category_dir(&cfg.complete_dir, &cat.dir);
        consider(dir);
    }
    dirs
}

fn sweep_gc_trash_tombstones_in_dir(dir: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() || !ft.is_dir() {
            continue;
        }
        let os_name = entry.file_name();
        let name = os_name.to_string_lossy();
        if !super::async_gc::is_gc_trash_tombstone_name(&name) {
            continue;
        }
        let entry_path = entry.path();
        if super::async_gc::is_live_async_gc_tombstone(&entry_path) {
            continue;
        }
        if std::fs::symlink_metadata(&entry_path)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
            && std::fs::remove_dir_all(&entry_path).is_ok()
        {
            removed += 1;
        }
    }
    removed
}

/// Sweep orphaned `.nzbrush_unpack_<id>`, `.nzbrush_publish_<id>`, and `.nzbrush_trash_<id>.__*`
/// staging directories left behind in configured target/category directories (plus crash-leftover
/// `.nzbrush_trash_gc_*` committed post-publish tombstones in `download_dir`) after a hard crash
/// (`SIGKILL` / power loss).
///
/// Safety guarantees:
/// - **Instance ownership**: For target-FS staging directories, only sweeps directories whose
///   sanitized job ID exists in `known_job_ids` (`sanitized_nzo_id -> raw_nzo_id`) from this
///   instance's `StateStore`. Directories belonging to another NZBrush instance sharing the same
///   NAS/target mount are never touched.
/// - **Zero-TOCTOU**: For live `.nzbrush_unpack_*` / `.nzbrush_publish_*` directories, invokes
///   `claim_trash_if_not_busy(raw_nzo_id, src_path, trash_path)` which atomically re-checks
///   liveness under the engine's active-job locks and renames `src_path -> trash_path` before
///   releasing the locks; recursive deletion runs strictly outside all locks. For committed
///   `.nzbrush_trash_gc_*` tombstones in `download_dir`, skips any tombstone currently reserved,
///   queued, or actively unlinking in this process's `nzbrush-async-gc` worker.
/// - Never follows symlinks or deletes outside allowed roots. A stale media marker is
///   removed only with a matching unlocked private hardlink for a known job.
pub(crate) fn sweep_orphaned_target_fs_staging_dirs<F>(
    cfg: &Config,
    known_job_ids: &HashMap<String, String>,
    mut claim_trash_if_not_busy: F,
) -> usize
where
    F: FnMut(&str, &Path, &Path) -> bool,
{
    use std::sync::atomic::AtomicU64;
    static SWEEP_NONCE: AtomicU64 = AtomicU64::new(1);

    let mut removed = 0usize;
    let target_dirs = if known_job_ids.is_empty() {
        Vec::new()
    } else {
        collect_allowed_target_dirs(cfg)
    };

    for dir in &target_dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() || !ft.is_dir() {
                continue;
            }
            let os_name = entry.file_name();
            let name = os_name.to_string_lossy();
            let entry_path = entry.path();
            #[cfg(unix)]
            marker::recover(&entry_path, &name, known_job_ids);
            if super::async_gc::is_gc_trash_tombstone_name(&name) {
                if !super::async_gc::is_live_async_gc_tombstone(&entry_path)
                    && std::fs::symlink_metadata(&entry_path)
                        .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
                    && std::fs::remove_dir_all(&entry_path).is_ok()
                {
                    removed += 1;
                }
                continue;
            }
            let (is_trash, suffix) = if let Some(s) = name
                .strip_prefix(".nzbrush_unpack_")
                .or_else(|| name.strip_prefix(".nzbrush_publish_"))
            {
                (false, s)
            } else if let Some(s) = name
                .strip_prefix(".nzbrush_trash_")
                .and_then(|rest| rest.split_once(".__").map(|(id, _)| id))
            {
                (true, s)
            } else {
                continue;
            };
            if suffix.is_empty() {
                continue;
            }
            let Some(raw_nzo_id) = known_job_ids.get(suffix) else {
                // Unknown job ID (e.g. owned by another NZBrush instance sharing this mount).
                continue;
            };
            if is_trash {
                // Already isolated under a unique trash name; verify still a real dir and delete.
                if std::fs::symlink_metadata(&entry_path)
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
                    && std::fs::remove_dir_all(&entry_path).is_ok()
                {
                    removed += 1;
                }
                continue;
            }
            let nonce = SWEEP_NONCE.fetch_add(1, Ordering::Relaxed);
            let trash_path = dir.join(format!(
                ".nzbrush_trash_{suffix}.__{}_{nonce}",
                std::process::id()
            ));
            if claim_trash_if_not_busy(raw_nzo_id, &entry_path, &trash_path)
                && std::fs::remove_dir_all(&trash_path).is_ok()
            {
                removed += 1;
            }
        }
    }

    if cfg.download_dir.is_dir()
        && assert_within_allowed_roots(&cfg.download_dir, &cfg.effective_root_dirs()).is_ok()
        && !target_dirs
            .iter()
            .any(|d| paths_refer_to_same_dir(d, &cfg.download_dir))
    {
        removed += sweep_gc_trash_tombstones_in_dir(&cfg.download_dir);
    }

    removed
}

/// Remove any leftover `.nzbrush_unpack_<id>` / `.nzbrush_publish_<id>` staging directory (plus
/// any `.nzbrush_trash_<id>.__*` leftovers) for a specific job across allowed target directories
/// (e.g., when a job or history item is deleted after a crash).
/// Never follows symlinks and never touches non-directory entries.
#[cfg(test)]
pub(crate) fn cleanup_target_fs_staging_dirs_for_job(cfg: &Config, nzo_id: &str) -> usize {
    let safe_id = nzbrush_core::nzb::sanitize_filename(nzo_id);
    if safe_id.is_empty() {
        return 0;
    }
    let exact_names = [
        format!(".nzbrush_unpack_{safe_id}"),
        format!(".nzbrush_publish_{safe_id}"),
    ];
    let trash_prefix = format!(".nzbrush_trash_{safe_id}.__");
    let mut removed = 0usize;
    for dir in collect_allowed_target_dirs(cfg) {
        for name in &exact_names {
            let candidate = dir.join(name);
            let Ok(meta) = std::fs::symlink_metadata(&candidate) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_dir() {
                continue;
            }
            if std::fs::remove_dir_all(&candidate).is_ok() {
                removed += 1;
            }
        }
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() || !ft.is_dir() {
                    continue;
                }
                if entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(&trash_prefix)
                    && std::fs::remove_dir_all(entry.path()).is_ok()
                {
                    removed += 1;
                }
            }
        }
    }
    removed
}
