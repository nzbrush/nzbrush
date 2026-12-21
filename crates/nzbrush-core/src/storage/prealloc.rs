use std::fs::File;

const MIN_PREALLOC_BYTES: u64 = 64 * 1024;
const MAX_PREALLOC_BYTES: u64 = 64 * 1024 * 1024 * 1024;

/// Best-effort physical extent preallocation hint (`[0, size)`) that **never** changes the
/// file's logical EOF (`st_size` / `File::metadata().len()`).
///
/// - Skips files smaller than 64 KiB (e.g. `.nfo`, `.sfv`) and sizes above 64 GiB (protecting
///   against bogus/corrupted archive or yEnc headers).
/// - On Linux: uses `fallocate(fd, FALLOC_FL_KEEP_SIZE, 0, size)`.
/// - On macOS: uses `fcntl(fd, F_PREALLOCATE, &mut fstore_t)` with contiguous preference and
///   non-contiguous fallback (`APFS` / `HFS+` keep `st_size` unchanged).
/// - Ignores unsupported-filesystem (`EOPNOTSUPP`, `ENOSYS`, `EINVAL`) or space (`ENOSPC`)
///   errors so downstream `write_all` + `StorageFaultProbe` handling remains authoritative.
pub fn try_preallocate_file(file: &File, size: u64) -> bool {
    if !(MIN_PREALLOC_BYTES..=MAX_PREALLOC_BYTES).contains(&size) {
        return false;
    }
    try_preallocate_file_os(file, size)
}

#[cfg(target_os = "linux")]
fn try_preallocate_file_os(file: &File, size: u64) -> bool {
    use std::os::fd::AsRawFd;

    // Memory-backed filesystems allocate pages synchronously on reservation.
    // Let writes fault them in incrementally instead of stalling the writer per volume.
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the descriptor stays live and statfs is read only on success.
    if unsafe { libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) } == 0 {
        let magic = unsafe { stat.assume_init() }.f_type as u32;
        if matches!(magic, 0x0102_1994 | 0x8584_58f6) {
            // TMPFS_MAGIC / RAMFS_MAGIC
            return false;
        }
    }
    let Ok(len) = libc::off_t::try_from(size) else {
        return false;
    };
    // SAFETY: `file` owns a live open descriptor for the duration of the call, and
    // `FALLOC_FL_KEEP_SIZE` reserves physical extents without mutating logical `st_size`.
    unsafe { libc::fallocate(file.as_raw_fd(), libc::FALLOC_FL_KEEP_SIZE, 0, len) == 0 }
}

#[cfg(target_os = "macos")]
fn try_preallocate_file_os(file: &File, size: u64) -> bool {
    use std::os::fd::AsRawFd;

    let fd = file.as_raw_fd();
    // `F_PEOFPOSMODE` allocates relative to current physical EOF; subtract any preexisting file
    // length so resuming a partial file never over-allocates beyond `size`.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let cur_len = if unsafe { libc::fstat(fd, &mut st) } == 0 && st.st_size > 0 {
        st.st_size as u64
    } else {
        0
    };
    if cur_len >= size {
        return true;
    }
    // Memory-backed filesystems allocate pages synchronously on reservation.
    // Let writes fault them in incrementally instead of stalling the writer per volume.
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the descriptor stays live and statfs is read only on success.
    if unsafe { libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) } == 0 {
        let magic = unsafe { stat.assume_init() }.f_type as u32;
        if matches!(magic, 0x0102_1994 | 0x8584_58f6) {
            // TMPFS_MAGIC / RAMFS_MAGIC
            return false;
        }
    }
    let Ok(len) = libc::off_t::try_from(size - cur_len) else {
        return false;
    };
    let mut store = libc::fstore_t {
        fst_flags: libc::F_ALLOCATECONTIG | libc::F_ALLOCATEALL,
        fst_posmode: libc::F_PEOFPOSMODE,
        fst_offset: 0,
        fst_length: len,
        fst_bytesalloc: 0,
    };
    // SAFETY: `fd` is a valid open file descriptor and `&mut store` points to an initialized
    // `libc::fstore_t` for `F_PREALLOCATE`, which reserves physical blocks while preserving `st_size`.
    if unsafe { libc::fcntl(fd, libc::F_PREALLOCATE, &mut store) } != -1 {
        return true;
    }
    store.fst_flags = libc::F_ALLOCATEALL;
    store.fst_bytesalloc = 0;
    unsafe { libc::fcntl(fd, libc::F_PREALLOCATE, &mut store) != -1 }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn try_preallocate_file_os(_file: &File, _size: u64) -> bool {
    false
}

/// Set `file`'s logical length to `target_len` and reclaim any excess physical extents
/// preallocated beyond `target_len` via `FALLOC_FL_KEEP_SIZE` / `F_PREALLOCATE`.
///
/// - On Linux (`ext4` / `XFS` / `Btrfs`), punches out `[target_len, preallocated_size)` (for
///   filesystems whose `setattr` short-circuits `new_size == old_size`) and invokes `ftruncate`
///   via `file.set_len(target_len)`.
/// - On macOS (`APFS` / `HFS+`), `vnop_setattr` treats `ftruncate(fd, cur_size)` as a no-op and
///   `F_PUNCHHOLE` clips to `st_size`, retaining post-EOF `F_PREALLOCATE` blocks across `close()`.
///   Briefly extending `st_size` by 1 byte into the preallocated tail forces the subsequent
///   `set_len(target_len)` through the shrink/extent-release path without altering `[0, target_len)`.
pub(super) fn set_len_and_trim_prealloc(
    file: &File,
    actual_len: u64,
    target_len: u64,
    preallocated_size: u64,
) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    if actual_len == target_len && preallocated_size > target_len {
        use std::os::fd::AsRawFd;

        if let (Ok(off), Ok(len)) = (
            libc::off_t::try_from(target_len),
            libc::off_t::try_from(preallocated_size - target_len),
        ) {
            // SAFETY: `file` is a live open descriptor and `FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE`
            // deallocates any preallocated blocks in `[target_len, preallocated_size)` without mutating `st_size`.
            unsafe {
                let _ = libc::fallocate(
                    file.as_raw_fd(),
                    libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                    off,
                    len,
                );
            }
        }
    }

    #[cfg(target_os = "macos")]
    if actual_len == target_len && preallocated_size > target_len {
        if let Some(bump) = target_len.checked_add(1) {
            let _ = file.set_len(bump);
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let _ = (actual_len, preallocated_size);

    file.set_len(target_len)
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn skip_memory_backed_reservation() {
    use std::os::fd::FromRawFd;
    // SAFETY: memfd_create returns a newly owned file descriptor on success.
    let fd = unsafe { libc::memfd_create(c"prealloc".as_ptr(), libc::MFD_CLOEXEC) };
    if fd < 0 {
        return;
    }
    let file = unsafe { File::from_raw_fd(fd) };
    assert!(!try_preallocate_file(&file, 1024 * 1024));
    assert_eq!(file.metadata().unwrap().len(), 0);
}
