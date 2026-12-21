use nzbrush_core::error::{NzbError, Result};
use std::collections::HashSet;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

pub(in crate::postproc) const COPY_CHUNK_BYTES: usize = 4 * 1024 * 1024;

#[cfg(any(target_os = "linux", target_os = "macos", test))]
#[derive(Debug)]
enum ReflinkOutcome {
    Cloned,
    Interrupted,
    Unsupported,
    Fatal(std::io::Error),
}

#[cfg(any(target_os = "linux", target_os = "macos", test))]
fn try_reflink_with<F>(cancel: &AtomicBool, mut attempt: F) -> Result<bool>
where
    F: FnMut() -> ReflinkOutcome,
{
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(NzbError::Cancelled);
        }
        match attempt() {
            ReflinkOutcome::Cloned => return Ok(true),
            ReflinkOutcome::Interrupted => continue,
            ReflinkOutcome::Unsupported => return Ok(false),
            ReflinkOutcome::Fatal(err) => return Err(err.into()),
        }
    }
}

#[cfg(target_os = "linux")]
const FICLONE: libc::Ioctl = 0x4004_9409u32 as libc::Ioctl;

#[cfg(target_os = "linux")]
fn classify_linux_reflink_error(err: std::io::Error) -> ReflinkOutcome {
    match err.raw_os_error() {
        Some(libc::EINTR) => ReflinkOutcome::Interrupted,
        Some(code)
            if code == libc::ENOTSUP
                || matches!(
                    code,
                    libc::EXDEV
                        | libc::EOPNOTSUPP
                        | libc::EINVAL
                        | libc::ENOSYS
                        | libc::EPERM
                        | libc::EBADF
                        | libc::EISDIR
                        | libc::ETXTBSY
                        | libc::EROFS
                        | libc::EACCES
                ) =>
        {
            ReflinkOutcome::Unsupported
        }
        _ => ReflinkOutcome::Fatal(err),
    }
}

#[cfg(target_os = "linux")]
fn try_linux_reflink(
    reader: &mut std::fs::File,
    writer: &mut std::fs::File,
    src_len: u64,
    cancel: &AtomicBool,
) -> Result<bool> {
    use std::os::fd::AsRawFd;

    if src_len == 0 {
        return Ok(false);
    }

    try_reflink_with(cancel, || {
        let in_fd = reader.as_raw_fd();
        let out_fd = writer.as_raw_fd();
        // SAFETY: `in_fd` and `out_fd` are live open descriptors owned by `reader` and `writer`
        // for the duration of the ioctl; `FICLONE` takes a single `c_int` source fd.
        let ret = unsafe { libc::ioctl(out_fd, FICLONE, in_fd) };
        if ret == 0 {
            return ReflinkOutcome::Cloned;
        }
        classify_linux_reflink_error(std::io::Error::last_os_error())
    })
}

#[cfg(target_os = "macos")]
const CLONE_NOFOLLOW: u32 = 0x0001;

#[cfg(target_os = "macos")]
extern "C" {
    fn clonefile(
        src: *const std::ffi::c_char,
        dst: *const std::ffi::c_char,
        flags: u32,
    ) -> std::ffi::c_int;
}

#[cfg(target_os = "macos")]
fn classify_macos_clonefile_error(err: std::io::Error) -> ReflinkOutcome {
    const DARWIN_EPERM: i32 = 1;
    const DARWIN_EINTR: i32 = 4;
    const DARWIN_EACCES: i32 = 13;
    const DARWIN_EEXIST: i32 = 17;
    const DARWIN_EXDEV: i32 = 18;
    const DARWIN_EINVAL: i32 = 22;
    const DARWIN_EROFS: i32 = 30;
    const DARWIN_ENOTSUP: i32 = 45;
    const DARWIN_ENOSYS: i32 = 78;
    const DARWIN_EOPNOTSUPP: i32 = 102;

    match err.raw_os_error() {
        Some(DARWIN_EINTR) => ReflinkOutcome::Interrupted,
        Some(
            DARWIN_EXDEV | DARWIN_ENOTSUP | DARWIN_EOPNOTSUPP | DARWIN_EINVAL | DARWIN_EPERM
            | DARWIN_EEXIST | DARWIN_ENOSYS | DARWIN_EACCES | DARWIN_EROFS,
        ) => ReflinkOutcome::Unsupported,
        _ => ReflinkOutcome::Fatal(err),
    }
}

#[cfg(target_os = "macos")]
fn try_macos_clonefile(src: &Path, dst: &Path, cancel: &AtomicBool) -> Result<bool> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    if cancel.load(Ordering::Relaxed) {
        return Err(NzbError::Cancelled);
    }

    // `clonefile` creates `dst` atomically and fails with `EEXIST` if `dst` already exists;
    // fall back to `File::create` + copy when overwriting an existing destination.
    match std::fs::symlink_metadata(dst) {
        Ok(_) => return Ok(false),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Ok(false),
    }

    // Only clone regular non-symlink sources; passing a symlink with `CLONE_NOFOLLOW` would
    // clone the symlink itself instead of copying the target's content.
    let Ok(src_meta) = std::fs::symlink_metadata(src) else {
        return Ok(false);
    };
    let ft = src_meta.file_type();
    if ft.is_symlink() || !ft.is_file() {
        return Ok(false);
    }

    let Ok(src_c) = CString::new(src.as_os_str().as_bytes()) else {
        return Ok(false);
    };
    let Ok(dst_c) = CString::new(dst.as_os_str().as_bytes()) else {
        return Ok(false);
    };

    try_reflink_with(cancel, || {
        // SAFETY: `src_c` and `dst_c` are valid NUL-terminated C strings alive for the call,
        // and `CLONE_NOFOLLOW` prevents following a symlink on `src`.
        let ret = unsafe { clonefile(src_c.as_ptr(), dst_c.as_ptr(), CLONE_NOFOLLOW) };
        if ret == 0 {
            return ReflinkOutcome::Cloned;
        }
        classify_macos_clonefile_error(std::io::Error::last_os_error())
    })
}

#[cfg(target_os = "macos")]
fn try_preopen_reflink(src: &Path, dst: &Path, cancel: &AtomicBool) -> Result<bool> {
    try_macos_clonefile(src, dst, cancel)
}

#[cfg(not(target_os = "macos"))]
fn try_preopen_reflink(_src: &Path, _dst: &Path, _cancel: &AtomicBool) -> Result<bool> {
    Ok(false)
}

#[cfg(target_os = "linux")]
fn try_fd_reflink(
    reader: &mut std::fs::File,
    writer: &mut std::fs::File,
    src_len: u64,
    cancel: &AtomicBool,
) -> Result<bool> {
    try_linux_reflink(reader, writer, src_len, cancel)
}

#[cfg(not(target_os = "linux"))]
fn try_fd_reflink(
    _reader: &mut std::fs::File,
    _writer: &mut std::fs::File,
    _src_len: u64,
    _cancel: &AtomicBool,
) -> Result<bool> {
    Ok(false)
}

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
                nzbrush_core::logging::work_progress::advance(n as u64);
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
        nzbrush_core::logging::work_progress::advance(n as u64);
    }
    Ok(())
}

fn copy_file_cancellable_with<PreReflink, FdReflink>(
    src: &Path,
    dst: &Path,
    cancel: &AtomicBool,
    preopen_reflink: PreReflink,
    fd_reflink: FdReflink,
) -> Result<()>
where
    PreReflink: FnOnce(&Path, &Path, &AtomicBool) -> Result<bool>,
    FdReflink: FnOnce(&mut std::fs::File, &mut std::fs::File, u64, &AtomicBool) -> Result<bool>,
{
    if cancel.load(Ordering::Relaxed) {
        return Err(NzbError::Cancelled);
    }

    match preopen_reflink(src, dst, cancel) {
        Ok(true) => return Ok(()),
        Ok(false) => {}
        Err(err) => {
            if !matches!(err, NzbError::Cancelled) {
                let _ = std::fs::remove_file(dst);
            }
            return Err(err);
        }
    }

    let mut reader = std::fs::File::open(src)?;
    let src_meta = reader.metadata().ok();
    let src_len = src_meta.as_ref().map(|m| m.len()).unwrap_or(0);
    let mut writer = std::fs::File::create(dst)?;

    let copy_res = (|| -> Result<()> {
        if fd_reflink(&mut reader, &mut writer, src_len, cancel)? {
            return Ok(());
        }
        let _progress = nzbrush_core::logging::work_progress::track("move", Some(src_len));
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

/// Copy `src` to `dst`, attempting zero-copy CoW reflink first (`clonefile` on macOS APFS,
/// `FICLONE` ioctl on Linux Btrfs/XFS/OCFS2), then in-kernel `copy_file_range` on Linux, and
/// lazily allocating a 4 MiB userspace buffer only when fallback is needed.
/// Removes partial `dst` on cancellation or I/O failure and preserves permissions and `mtime`.
pub(in crate::postproc) fn copy_file_cancellable(
    src: &Path,
    dst: &Path,
    cancel: &AtomicBool,
) -> Result<()> {
    copy_file_cancellable_with(src, dst, cancel, try_preopen_reflink, try_fd_reflink)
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_apfs_clonefile_cow_metadata_and_overwrite() {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("apfs_src.bin");
        let dst = tmp.path().join("apfs_dst.bin");
        let src_bytes: Vec<u8> = (0..131_072usize)
            .map(|i| ((i.wrapping_mul(73) ^ (i >> 5)) & 0xff) as u8)
            .collect();
        std::fs::write(&src, &src_bytes).unwrap();

        let target_mtime = UNIX_EPOCH + Duration::from_secs(1_710_123_456);
        let target_mtime_secs = target_mtime.duration_since(UNIX_EPOCH).unwrap().as_secs();
        {
            let f = std::fs::OpenOptions::new().write(true).open(&src).unwrap();
            f.set_permissions(std::fs::Permissions::from_mode(0o750))
                .unwrap();
            f.set_modified(target_mtime).unwrap();
        }

        let src_meta = std::fs::metadata(&src).unwrap();
        let expected_mode = src_meta.permissions().mode() & 0o777;
        let expected_mtime_secs = src_meta
            .modified()
            .unwrap()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let assert_copied_metadata_and_independence = |dst_path: &Path| {
            assert_eq!(std::fs::read(dst_path).unwrap(), src_bytes);

            let dst_meta = std::fs::metadata(dst_path).unwrap();
            assert_eq!(dst_meta.permissions().mode() & 0o777, expected_mode);
            assert_eq!(
                dst_meta
                    .modified()
                    .unwrap()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_secs(),
                expected_mtime_secs
            );

            // CoW / copy independence: mutating `dst` must not alter `src`.
            {
                let mut f = std::fs::OpenOptions::new()
                    .write(true)
                    .open(dst_path)
                    .unwrap();
                f.write_all(&[0xAA; 4096]).unwrap();
            }
            assert_eq!(std::fs::read(&src).unwrap(), src_bytes);
            assert_eq!(&std::fs::read(dst_path).unwrap()[..4096], &[0xAA; 4096]);
        };

        let cancel = AtomicBool::new(false);
        match try_macos_clonefile(&src, &dst, &cancel) {
            Ok(true) => {
                // APFS / clonefile-capable volume: confirm POSIX mode + mtime + CoW independence.
                assert_eq!(expected_mode, 0o750);
                assert_eq!(expected_mtime_secs, target_mtime_secs);
                assert_copied_metadata_and_independence(&dst);
            }
            Ok(false) => {
                // Non-clonefile volume (e.g. exFAT or network share): `clonefile` must not leave a
                // partial destination behind, and the fallback copy must preserve bytes, metadata,
                // and independent mutation.
                assert!(
                    matches!(
                        std::fs::symlink_metadata(&dst),
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound
                    ),
                    "unsupported clonefile must not leave destination behind"
                );
                copy_file_cancellable(&src, &dst, &cancel).unwrap();
                assert_copied_metadata_and_independence(&dst);
            }
            Err(err) => {
                panic!("try_macos_clonefile failed with unexpected error: {err}");
            }
        }

        // Existing `dst` must overwrite cleanly via fallback (since `clonefile` yields `EEXIST`).
        let dst_existing = tmp.path().join("existing_dst.bin");
        std::fs::write(&dst_existing, b"stale destination bytes").unwrap();
        copy_file_cancellable(&src, &dst_existing, &cancel).unwrap();
        assert_eq!(std::fs::read(&dst_existing).unwrap(), src_bytes);
        assert_eq!(
            std::fs::metadata(&dst_existing)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            expected_mode
        );

        // Empty regular file copies cleanly through `copy_file_cancellable`.
        let empty_src = tmp.path().join("empty_src.bin");
        let empty_dst = tmp.path().join("empty_dst.bin");
        std::fs::write(&empty_src, b"").unwrap();
        copy_file_cancellable(&empty_src, &empty_dst, &cancel).unwrap();
        assert!(std::fs::read(&empty_dst).unwrap().is_empty());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_clonefile_symlink_fallback_copies_target_contents() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src.bin");
        let link_src = tmp.path().join("src_link.bin");
        let dst_from_link = tmp.path().join("dst_from_link.bin");
        let src_bytes: Vec<u8> = (0..(64 * 1024)).map(|i| (i % 251) as u8).collect();
        std::fs::write(&src, &src_bytes).unwrap();

        if let Err(err) = symlink(&src, &link_src) {
            const DARWIN_EPERM: i32 = 1;
            const DARWIN_ENOTSUP: i32 = 45;
            const DARWIN_ENOSYS: i32 = 78;
            const DARWIN_EOPNOTSUPP: i32 = 102;
            let unsupported = matches!(
                err.kind(),
                std::io::ErrorKind::Unsupported | std::io::ErrorKind::PermissionDenied
            ) || matches!(
                err.raw_os_error(),
                Some(DARWIN_ENOTSUP | DARWIN_EOPNOTSUPP | DARWIN_ENOSYS | DARWIN_EPERM)
            );
            if unsupported {
                return;
            }
            panic!("unexpected error creating symlink for fallback test: {err}");
        }

        let cancel = AtomicBool::new(false);
        copy_file_cancellable(&link_src, &dst_from_link, &cancel).unwrap();
        let link_dst_meta = std::fs::symlink_metadata(&dst_from_link).unwrap();
        assert!(!link_dst_meta.file_type().is_symlink());
        assert!(link_dst_meta.file_type().is_file());
        assert_eq!(std::fs::read(&dst_from_link).unwrap(), src_bytes);
    }

    #[test]
    fn reflink_unsupported_falls_back_to_copy_path() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("fallback_src.bin");
        let dst = tmp.path().join("fallback_dst.bin");
        let payload: Vec<u8> = (0..65_536usize).map(|i| (i % 251) as u8).collect();
        std::fs::write(&src, &payload).unwrap();

        let target_mtime = UNIX_EPOCH + Duration::from_secs(1_712_000_000);
        {
            let f = std::fs::OpenOptions::new().write(true).open(&src).unwrap();
            f.set_modified(target_mtime).unwrap();
        }

        let cancel = AtomicBool::new(false);
        let mut pre_attempts = 0usize;
        let mut fd_attempts = 0usize;

        copy_file_cancellable_with(
            &src,
            &dst,
            &cancel,
            |_s, _d, c| {
                try_reflink_with(c, || {
                    pre_attempts += 1;
                    if pre_attempts == 1 {
                        ReflinkOutcome::Interrupted
                    } else {
                        ReflinkOutcome::Unsupported
                    }
                })
            },
            |_r, _w, _len, c| {
                try_reflink_with(c, || {
                    fd_attempts += 1;
                    if fd_attempts == 1 {
                        ReflinkOutcome::Interrupted
                    } else {
                        ReflinkOutcome::Unsupported
                    }
                })
            },
        )
        .unwrap();

        assert_eq!(pre_attempts, 2);
        assert_eq!(fd_attempts, 2);
        assert_eq!(std::fs::read(&dst).unwrap(), payload);
        assert_eq!(
            std::fs::metadata(&dst)
                .unwrap()
                .modified()
                .unwrap()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            target_mtime.duration_since(UNIX_EPOCH).unwrap().as_secs()
        );

        // Verify `ReflinkOutcome::Cloned` short-circuits cleanly after an `EINTR` retry.
        let mut clone_attempts = 0usize;
        let cloned = try_reflink_with(&cancel, || {
            clone_attempts += 1;
            if clone_attempts == 1 {
                ReflinkOutcome::Interrupted
            } else {
                ReflinkOutcome::Cloned
            }
        })
        .unwrap();
        assert!(cloned);
        assert_eq!(clone_attempts, 2);
    }

    #[test]
    fn reflink_fatal_enospc_propagates_and_cleans_up_dst() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("fatal_src.bin");
        std::fs::write(&src, b"important payload").unwrap();
        let cancel = AtomicBool::new(false);

        // 1. Pre-open reflink fatal error removes partial `dst` and propagates error.
        let dst_pre = tmp.path().join("fatal_pre_dst.bin");
        let err = copy_file_cancellable_with(
            &src,
            &dst_pre,
            &cancel,
            |_s, d, c| {
                std::fs::write(d, b"partial").unwrap();
                try_reflink_with(c, || {
                    ReflinkOutcome::Fatal(std::io::Error::from_raw_os_error(28))
                })
            },
            |_r, _w, _len, _c| unreachable!("must not run fd reflink after pre-open fatal error"),
        )
        .unwrap_err();
        assert!(!matches!(err, NzbError::Cancelled));
        assert!(
            !dst_pre.exists(),
            "partial dst must be removed after pre-open reflink fatal error"
        );

        // 2. Fd-based reflink fatal error removes created `dst` and propagates error.
        let dst_fd = tmp.path().join("fatal_fd_dst.bin");
        let err = copy_file_cancellable_with(
            &src,
            &dst_fd,
            &cancel,
            |_s, _d, _c| Ok(false),
            |_r, _w, _len, c| {
                try_reflink_with(c, || {
                    ReflinkOutcome::Fatal(std::io::Error::from_raw_os_error(28))
                })
            },
        )
        .unwrap_err();
        assert!(!matches!(err, NzbError::Cancelled));
        assert!(
            !dst_fd.exists(),
            "created dst must be removed after fd reflink fatal error"
        );
    }

    #[test]
    fn reflink_cancellation_returns_cancelled_without_creating_dst() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("cancel_src.bin");
        let dst = tmp.path().join("cancel_dst.bin");
        std::fs::write(&src, b"cancel payload").unwrap();

        let cancel_true = AtomicBool::new(true);
        let mut pre_called = false;
        let mut fd_called = false;
        let err = copy_file_cancellable_with(
            &src,
            &dst,
            &cancel_true,
            |_s, _d, _c| {
                pre_called = true;
                Ok(true)
            },
            |_r, _w, _len, _c| {
                fd_called = true;
                Ok(true)
            },
        )
        .unwrap_err();
        assert!(matches!(err, NzbError::Cancelled));
        assert!(!pre_called);
        assert!(!fd_called);
        assert!(!dst.exists());

        // Mid-retry cancellation after `EINTR` also aborts cleanly.
        let cancel_on_retry = AtomicBool::new(false);
        let err = try_reflink_with(&cancel_on_retry, || {
            cancel_on_retry.store(true, Ordering::Relaxed);
            ReflinkOutcome::Interrupted
        })
        .unwrap_err();
        assert!(matches!(err, NzbError::Cancelled));
    }
}
