use nzbrush_core::error::{NzbError, Result};
use std::collections::HashSet;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

pub(in crate::postproc) const COPY_CHUNK_BYTES: usize = 4 * 1024 * 1024;

#[cfg(any(target_os = "linux", test))]
#[derive(Debug)]
pub(in crate::postproc) enum RangeCopyOutcome {
    Transferred(usize),
    Eof,
    Interrupted,
    Unsupported,
    Fatal(std::io::Error),
}

#[cfg(any(target_os = "linux", test))]
pub(in crate::postproc) fn try_copy_via_range_fn<F>(
    reader: &mut std::fs::File,
    writer: &mut std::fs::File,
    src_len: u64,
    cancel: &AtomicBool,
    mut copy_chunk: F,
) -> Result<bool>
where
    F: FnMut(&mut std::fs::File, &mut std::fs::File, usize) -> RangeCopyOutcome,
{
    use std::io::{Seek, SeekFrom};

    let mut copied: u64 = 0;
    let mut first_call = true;

    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(NzbError::Cancelled);
        }
        match copy_chunk(reader, writer, COPY_CHUNK_BYTES) {
            RangeCopyOutcome::Transferred(n) if n > 0 => {
                copied = copied.saturating_add(n as u64);
                first_call = false;
            }
            RangeCopyOutcome::Transferred(_) | RangeCopyOutcome::Eof => {
                if first_call && src_len > 0 {
                    // Kernel reported immediate EOF on a non-empty file (e.g. special filesystem):
                    // verify both offsets at `copied` (0) and fall back to userspace read+write.
                    reader.seek(SeekFrom::Start(copied))?;
                    writer.seek(SeekFrom::Start(copied))?;
                    return Ok(false);
                }
                return Ok(true);
            }
            RangeCopyOutcome::Interrupted => continue,
            RangeCopyOutcome::Unsupported => {
                // Defensively align both file offsets to `copied` before userspace fallback so a
                // mid-file fallback continues seamlessly from the exact byte boundary.
                reader.seek(SeekFrom::Start(copied))?;
                writer.seek(SeekFrom::Start(copied))?;
                return Ok(false);
            }
            RangeCopyOutcome::Fatal(err) => return Err(err.into()),
        }
    }
}

#[cfg(target_os = "linux")]
fn try_linux_copy_file_range(
    reader: &mut std::fs::File,
    writer: &mut std::fs::File,
    src_len: u64,
    cancel: &AtomicBool,
) -> Result<bool> {
    use std::os::fd::AsRawFd;

    try_copy_via_range_fn(reader, writer, src_len, cancel, |r, w, chunk_len| {
        let in_fd = r.as_raw_fd();
        let out_fd = w.as_raw_fd();
        // SAFETY: `in_fd` and `out_fd` are live open descriptors owned by `r` and `w` for the
        // duration of the syscall; null offset pointers instruct the kernel to use and update
        // both open file descriptions' offsets in lockstep.
        let ret = unsafe {
            libc::copy_file_range(
                in_fd,
                std::ptr::null_mut(),
                out_fd,
                std::ptr::null_mut(),
                chunk_len,
                0,
            )
        };
        if ret > 0 {
            return RangeCopyOutcome::Transferred(ret as usize);
        }
        if ret == 0 {
            return RangeCopyOutcome::Eof;
        }
        let err = std::io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EINTR) => RangeCopyOutcome::Interrupted,
            Some(
                libc::ENOSYS
                | libc::EXDEV
                | libc::EINVAL
                | libc::EOPNOTSUPP
                | libc::EPERM
                | libc::EBADF,
            ) => RangeCopyOutcome::Unsupported,
            _ => RangeCopyOutcome::Fatal(err),
        }
    })
}

#[cfg(not(target_os = "linux"))]
fn try_linux_copy_file_range(
    _reader: &mut std::fs::File,
    _writer: &mut std::fs::File,
    _src_len: u64,
    _cancel: &AtomicBool,
) -> Result<bool> {
    Ok(false)
}

pub(in crate::postproc) fn copy_remaining_read_write(
    reader: &mut std::fs::File,
    writer: &mut std::fs::File,
    cancel: &AtomicBool,
) -> Result<()> {
    let mut buf = vec![0u8; COPY_CHUNK_BYTES];
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(NzbError::Cancelled);
        }
        let n = match reader.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n])?;
    }
    Ok(())
}

/// Copy `src` to `dst` in 4 MiB cancellable chunks, attempting in-kernel `copy_file_range` first
/// on Linux and lazily allocating a 4 MiB userspace buffer only when fallback is needed.
/// Removes partial `dst` on cancellation or I/O failure and preserves permissions and `mtime`.
pub(in crate::postproc) fn copy_file_cancellable(
    src: &Path,
    dst: &Path,
    cancel: &AtomicBool,
) -> Result<()> {
    if cancel.load(Ordering::Relaxed) {
        return Err(NzbError::Cancelled);
    }
    let mut reader = std::fs::File::open(src)?;
    let src_meta = reader.metadata().ok();
    let src_len = src_meta.as_ref().map(|m| m.len()).unwrap_or(0);
    let mut writer = std::fs::File::create(dst)?;

    let copy_res = (|| -> Result<()> {
        let done_in_kernel = try_linux_copy_file_range(&mut reader, &mut writer, src_len, cancel)?;
        if !done_in_kernel {
            copy_remaining_read_write(&mut reader, &mut writer, cancel)?;
        }
        Ok(())
    })();

    if let Err(err) = copy_res {
        drop(writer);
        let _ = std::fs::remove_file(dst);
        return Err(err);
    }

    if let Some(ref meta) = src_meta {
        let _ = writer.set_permissions(meta.permissions());
    }
    if let Some(mtime) = src_meta.as_ref().and_then(|m| m.modified().ok()) {
        let _ = writer.set_modified(mtime);
    }
    Ok(())
}

/// Move an ephemeral extracted file out of `unpack_staging` into `publish_staging` via `rename`
/// first (avoiding `hard_link` + `unlink` on same-FS), falling back to `stage_file_for_publish`.
/// Must NEVER be called on files inside `job.work_dir`.
pub(in crate::postproc) fn stage_ephemeral_unpack_file(
    src: &Path,
    dest: &Path,
) -> std::io::Result<()> {
    if std::fs::rename(src, dest).is_ok() {
        return Ok(());
    }
    super::stage_file_for_publish(src, dest, true)
}

/// Remove skipped `.rev` / AppleDouble junk files inside `direct_src_dir` and prune empty
/// non-ancestor directories deepest-first via `remove_dir` so `direct_src_dir` can be renamed
/// directly to `publish_staging` in O(1).
pub(in crate::postproc) fn prepare_direct_unpack_dir_for_rename(
    direct_src_dir: &Path,
    skipped_files: &[PathBuf],
    subdirs: &[PathBuf],
    retained_srcs: &[PathBuf],
) -> std::io::Result<()> {
    for skipped in skipped_files {
        if skipped.starts_with(direct_src_dir) && std::fs::symlink_metadata(skipped).is_ok() {
            std::fs::remove_file(skipped)?;
        }
    }

    let mut retained_ancestors: HashSet<PathBuf> =
        HashSet::with_capacity(retained_srcs.len().min(64) + 2);
    retained_ancestors.insert(direct_src_dir.to_path_buf());
    for src in retained_srcs {
        let mut cur_opt = src.parent();
        while let Some(cur) = cur_opt {
            if !cur.starts_with(direct_src_dir) || retained_ancestors.contains(cur) {
                break;
            }
            retained_ancestors.insert(cur.to_path_buf());
            cur_opt = cur.parent();
        }
    }

    let mut prunable: Vec<&PathBuf> = subdirs
        .iter()
        .filter(|d| {
            d.as_path() != direct_src_dir
                && d.starts_with(direct_src_dir)
                && !retained_ancestors.contains(d.as_path())
        })
        .collect();
    prunable.sort_by_key(|d| std::cmp::Reverse(d.as_os_str().len()));

    for dir in prunable {
        if std::fs::symlink_metadata(dir).is_ok() {
            std::fs::remove_dir(dir)?;
        }
    }
    Ok(())
}

/// Move non-retained files and non-ancestor subdirectories out of `work_dir` into sibling hidden
/// `stash_dir`, recording `(original_path_in_work_dir, stashed_path)` pairs so rollback is exact.
pub(in crate::postproc) fn stash_unretained_work_dir_entries(
    work_dir: &Path,
    stash_dir: &Path,
    retained_rel_paths: &[PathBuf],
) -> std::io::Result<Vec<(PathBuf, PathBuf)>> {
    if stash_dir.exists() {
        std::fs::remove_dir_all(stash_dir)?;
    }

    let mut retained_files_abs: HashSet<PathBuf> = HashSet::with_capacity(retained_rel_paths.len());
    let mut retained_ancestor_dirs: HashSet<PathBuf> =
        HashSet::with_capacity(retained_rel_paths.len().min(64) + 2);
    retained_ancestor_dirs.insert(work_dir.to_path_buf());

    for rel in retained_rel_paths {
        let abs = work_dir.join(rel);
        let mut cur_opt = abs.parent();
        while let Some(cur) = cur_opt {
            if !cur.starts_with(work_dir) || retained_ancestor_dirs.contains(cur) {
                break;
            }
            retained_ancestor_dirs.insert(cur.to_path_buf());
            cur_opt = cur.parent();
        }
        retained_files_abs.insert(abs);
    }

    let mut stashed_moves: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut stash_created = false;
    let mut retained_seen = 0usize;
    let mut stack = vec![work_dir.to_path_buf()];

    let res: std::io::Result<()> = (|| {
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir)? {
                let entry = entry?;
                let path = entry.path();
                let ft = entry.file_type()?;
                if !ft.is_symlink() && ft.is_dir() {
                    if retained_ancestor_dirs.contains(&path) {
                        stack.push(path);
                        continue;
                    }
                } else if !ft.is_symlink() && ft.is_file() && retained_files_abs.contains(&path) {
                    retained_seen += 1;
                    continue;
                }

                if !stash_created {
                    std::fs::create_dir_all(stash_dir)?;
                    stash_created = true;
                }
                let stash_target = stash_dir.join(format!("s_{}", stashed_moves.len()));
                std::fs::rename(&path, &stash_target)?;
                stashed_moves.push((path, stash_target));
            }
        }
        if retained_seen != retained_files_abs.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!(
                    "Retained candidate file missing in work_dir ({retained_seen} found vs {} expected)",
                    retained_files_abs.len()
                ),
            ));
        }
        Ok(())
    })();

    if let Err(err) = res {
        restore_work_dir_stash(&stashed_moves, stash_dir);
        return Err(err);
    }
    Ok(stashed_moves)
}

/// Restore all stashed `(original_path_in_work_dir, stashed_path)` entries back into `work_dir`
/// in reverse order and remove `stash_dir`.
pub(in crate::postproc) fn restore_work_dir_stash(
    stashed_moves: &[(PathBuf, PathBuf)],
    stash_dir: &Path,
) {
    for (orig_path, stashed_path) in stashed_moves.iter().rev() {
        if let Some(parent) = orig_path.parent() {
            if !parent.exists() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        let _ = std::fs::rename(stashed_path, orig_path);
    }
    if stash_dir.exists() {
        let _ = std::fs::remove_dir_all(stash_dir);
    }
}
